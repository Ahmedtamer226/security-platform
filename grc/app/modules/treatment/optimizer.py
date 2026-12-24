"""Budget-constrained treatment selection (SRS M11-02).

0/1 integer programme, solved with PuLP (CBC):

    maximise    sum(reduction_i * x_i)            (expected risk reduction)
    then        minimise sum(cost_i * x_i)         (cheapest among equally good portfolios)
    subject to  sum(cost_i * x_i) <= budget
                x_i = 1                           for mandatory treatments
                x_i <= x_j                        if treatment i depends on treatment j
                sum(reduction_i * x_i) <= cap_r   for each risk r (a residual score cannot
                                                  fall below 1, so reductions on the same
                                                  risk cannot add up past score - 1)
                x_i in {0, 1}

The two goals are combined into one objective with a weight W = total cost + 1, so one
extra point of reduction always outweighs any cost saving. Every number is computed by this
code; no LLM is involved. `solve_exhaustive` is an exact brute-force solver with the same
rules, used to check PuLP's answers in tests (and handy to explain in the oral exam).
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field


class OptimizerError(ValueError):
    """The problem is infeasible or invalid; the message explains why."""


class SolverUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class Candidate:
    id: str
    label: str
    cost: int
    reduction: int
    group: str  # risk_id
    mandatory: bool = False
    depends_on: tuple[str, ...] = ()


@dataclass
class Result:
    budget: int
    selected: list[str]
    rejected: list[str]
    total_cost: int
    total_reduction: int
    remaining_budget: int
    solver: str
    explanations: dict[str, str] = field(default_factory=dict)


def _validate(candidates: list[Candidate], budget: int, caps: dict[str, int]) -> None:
    if budget < 0:
        raise OptimizerError("The budget cannot be negative")
    ids = {c.id for c in candidates}
    if len(ids) != len(candidates):
        raise OptimizerError("Duplicate treatment ids")
    for c in candidates:
        if c.cost < 0 or c.reduction < 0:
            raise OptimizerError(f"{c.label}: cost and reduction must be >= 0")
        for dep in c.depends_on:
            if dep not in ids:
                raise OptimizerError(f"{c.label} depends on {dep}, which is not a candidate")
        if c.group not in caps:
            raise OptimizerError(f"{c.label}: no reduction cap for its risk")
    mandatory_cost = sum(c.cost for c in candidates if c.mandatory)
    if mandatory_cost > budget:
        raise OptimizerError(
            f"Mandatory treatments cost {mandatory_cost}, more than the budget of {budget}"
        )


def _feasible(
    chosen: set[str], by_id: dict[str, Candidate], budget: int, caps: dict[str, int]
) -> bool:
    if sum(by_id[i].cost for i in chosen) > budget:
        return False
    for c in by_id.values():
        if c.mandatory and c.id not in chosen:
            return False
        if c.id in chosen and any(d not in chosen for d in c.depends_on):
            return False
    per_group: dict[str, int] = {}
    for i in chosen:
        per_group[by_id[i].group] = per_group.get(by_id[i].group, 0) + by_id[i].reduction
    return all(total <= caps[g] for g, total in per_group.items())


def solve_exhaustive(
    candidates: list[Candidate], budget: int, caps: dict[str, int], limit: int = 20
) -> Result:
    """Try every subset. Exact, but only for small inputs (2^n subsets)."""
    _validate(candidates, budget, caps)
    if len(candidates) > limit:
        raise OptimizerError(f"Exhaustive search is limited to {limit} candidates")
    by_id = {c.id: c for c in candidates}
    best: tuple[int, int, tuple[str, ...]] | None = None
    ordered = sorted(by_id)
    for size in range(len(ordered) + 1):
        for combo in itertools.combinations(ordered, size):
            chosen = set(combo)
            if not _feasible(chosen, by_id, budget, caps):
                continue
            reduction = sum(by_id[i].reduction for i in chosen)
            cost = sum(by_id[i].cost for i in chosen)
            key = (reduction, -cost, tuple(sorted(chosen)))
            if best is None or key[:2] > best[:2]:
                best = key
    if best is None:
        raise OptimizerError("No combination satisfies the mandatory and dependency rules")
    return _result(candidates, set(best[2]), budget, caps, "exhaustive")


def solve(candidates: list[Candidate], budget: int, caps: dict[str, int]) -> Result:
    """Solve with PuLP/CBC (deterministic for identical input)."""
    _validate(candidates, budget, caps)
    try:
        import pulp
    except ImportError as exc:  # pragma: no cover - pulp is a runtime dependency
        raise SolverUnavailable("PuLP is not installed") from exc
    if not candidates:
        return _result(candidates, set(), budget, caps, "pulp-cbc")

    problem = pulp.LpProblem("treatment_portfolio", pulp.LpMaximize)
    x = {c.id: pulp.LpVariable(f"x_{n}", cat="Binary") for n, c in enumerate(candidates)}
    weight = sum(c.cost for c in candidates) + 1
    problem += pulp.lpSum((c.reduction * weight - c.cost) * x[c.id] for c in candidates)
    problem += pulp.lpSum(c.cost * x[c.id] for c in candidates) <= budget, "budget"
    for c in candidates:
        if c.mandatory:
            problem += x[c.id] == 1, f"mandatory_{c.id}"
        for dep in c.depends_on:
            problem += x[c.id] <= x[dep], f"dep_{c.id}_{dep}"
    for group, cap in caps.items():
        members = [c for c in candidates if c.group == group]
        if members:
            problem += pulp.lpSum(c.reduction * x[c.id] for c in members) <= cap, f"cap_{group}"
    # gapRel=0: prove optimality; objective values are integers, so gapAbs < 1 is exact.
    status = problem.solve(pulp.PULP_CBC_CMD(msg=False, gapRel=0, gapAbs=0.5))
    if pulp.LpStatus[status] != "Optimal":
        raise OptimizerError(f"No feasible portfolio ({pulp.LpStatus[status]})")
    chosen = {c.id for c in candidates if (x[c.id].value() or 0) > 0.5}
    return _result(candidates, chosen, budget, caps, "pulp-cbc")


def _result(
    candidates: list[Candidate], chosen: set[str], budget: int, caps: dict[str, int], solver: str
) -> Result:
    by_id = {c.id: c for c in candidates}
    total_cost = sum(by_id[i].cost for i in chosen)
    total_reduction = sum(by_id[i].reduction for i in chosen)
    remaining = budget - total_cost
    used: dict[str, int] = {}
    for i in chosen:
        used[by_id[i].group] = used.get(by_id[i].group, 0) + by_id[i].reduction
    needed_by = {
        c.id: [d.label for d in candidates if c.id in d.depends_on and d.id in chosen]
        for c in candidates
    }

    explanations = {}
    for c in candidates:
        if c.id in chosen:
            parts = [f"Selected: reduces risk by {c.reduction} point(s) for {c.cost}"]
            if c.cost:
                parts.append(f"({c.reduction * 1000 / c.cost:.1f} points per 1,000 spent)")
            if c.mandatory:
                parts.append("- marked mandatory")
            if needed_by[c.id]:
                parts.append(f"- required by {', '.join(needed_by[c.id])}")
            explanations[c.id] = " ".join(parts) + "."
            continue
        missing = [by_id[d].label for d in c.depends_on if d not in chosen]
        if missing:
            explanations[c.id] = f"Not selected: depends on {', '.join(missing)}, not selected."
        elif c.cost > remaining:
            explanations[c.id] = (
                f"Not selected: costs {c.cost}, more than the {remaining} left; the selected "
                "set gives more total reduction for the budget."
            )
        elif used.get(c.group, 0) + c.reduction > caps[c.group]:
            explanations[c.id] = (
                "Not selected: the selected treatments already bring this risk to its "
                "floor (residual score 1)."
            )
        else:
            explanations[c.id] = "Not selected: it adds no risk reduction."
    return Result(
        budget=budget,
        selected=sorted(chosen),
        rejected=sorted(set(by_id) - chosen),
        total_cost=total_cost,
        total_reduction=total_reduction,
        remaining_budget=remaining,
        solver=solver,
        explanations=explanations,
    )
