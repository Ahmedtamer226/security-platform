"""Single-point-of-failure (SPOF) analysis over the asset dependency graph (SRS M10-02).

Edges come from the registry's `depends_on`: "A depends on B" means B failing harms A.

For every asset we report:
- direct_dependents / transitive_dependents: who is harmed if it fails;
- articulation_point: removing it splits the (undirected) dependency graph, so some
  assets lose every path to the rest of the environment;
- highest_dependent_tier: the most critical asset harmed by its failure.

The registry does not model redundancy (failover pairs, clusters), so any asset with
dependents is a *potential* SPOF; `spof` is true when it has at least one transitive
dependent. That limitation is stated in the methodology document.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass(frozen=True)
class Node:
    asset_id: str
    hostname: str
    criticality_tier: int
    depends_on: tuple[str, ...]


def _reverse_edges(nodes: dict[str, Node]) -> dict[str, set[str]]:
    dependents: dict[str, set[str]] = defaultdict(set)
    for node in nodes.values():
        for dep in node.depends_on:
            if dep in nodes:
                dependents[dep].add(node.asset_id)
    return dependents


def transitive_dependents(nodes: dict[str, Node]) -> dict[str, set[str]]:
    direct = _reverse_edges(nodes)
    result: dict[str, set[str]] = {}
    for start in nodes:
        seen: set[str] = set()
        queue = deque(direct.get(start, ()))
        while queue:
            current = queue.popleft()
            if current in seen or current == start:
                continue
            seen.add(current)
            queue.extend(direct.get(current, ()))
        result[start] = seen
    return result


def articulation_points(nodes: dict[str, Node]) -> set[str]:
    """Tarjan's algorithm on the undirected version of the graph (iterative DFS)."""
    adjacency: dict[str, set[str]] = defaultdict(set)
    for node in nodes.values():
        adjacency.setdefault(node.asset_id, set())
        for dep in node.depends_on:
            if dep in nodes and dep != node.asset_id:
                adjacency[node.asset_id].add(dep)
                adjacency[dep].add(node.asset_id)

    discovery: dict[str, int] = {}
    low: dict[str, int] = {}
    points: set[str] = set()
    counter = 0

    for root in sorted(adjacency):
        if root in discovery:
            continue
        discovery[root] = low[root] = counter
        counter += 1
        root_children = 0
        # stack items: (node, parent, iterator over neighbours)
        stack = [(root, None, iter(sorted(adjacency[root])))]
        while stack:
            node, parent, neighbours = stack[-1]
            advanced = False
            for nxt in neighbours:
                if nxt == parent:
                    continue
                if nxt in discovery:
                    low[node] = min(low[node], discovery[nxt])
                    continue
                discovery[nxt] = low[nxt] = counter
                counter += 1
                if node == root:
                    root_children += 1
                stack.append((nxt, node, iter(sorted(adjacency[nxt]))))
                advanced = True
                break
            if advanced:
                continue
            stack.pop()
            if parent is not None:
                low[parent] = min(low[parent], low[node])
                if parent != root and low[node] >= discovery[parent]:
                    points.add(parent)
        if root_children > 1:
            points.add(root)
    return points


def analyse(nodes: dict[str, Node]) -> list[dict]:
    direct = _reverse_edges(nodes)
    transitive = transitive_dependents(nodes)
    cut_points = articulation_points(nodes)
    report = []
    for asset_id, node in nodes.items():
        harmed = transitive[asset_id]
        tiers = [nodes[a].criticality_tier for a in harmed]
        report.append(
            {
                "asset_id": asset_id,
                "hostname": node.hostname,
                "criticality_tier": node.criticality_tier,
                "direct_dependents": sorted(direct.get(asset_id, set())),
                "transitive_dependent_count": len(harmed),
                "transitive_dependents": sorted(harmed),
                "highest_dependent_tier": min(tiers) if tiers else None,
                "articulation_point": asset_id in cut_points,
                "spof": bool(harmed),
            }
        )
    report.sort(key=lambda r: (-r["transitive_dependent_count"], r["criticality_tier"]))
    return report
