"""Graph export: JSON (node-link) and the complete, uncapped payload for the interactive WebGL dependency explorer."""
from __future__ import annotations

import math
from collections import defaultdict
from typing import Optional

import networkx as nx

from graph.graph_builder import roots_of


def graph_to_json(g: nx.DiGraph, validation: dict | None = None) -> dict:
    return {
        "directed": True, "semantics": "edge parent->child means parent depends on child",
        "nodes": [{"id": n, **{k: v for k, v in a.items()}} for n, a in g.nodes(data=True)],
        "edges": [{"source": u, "target": v, **a} for u, v, a in g.edges(data=True)],
        "roots": roots_of(g), "validation": validation or {},
    }


def _name(label: str, version: str | None) -> str:
    return label[: -len(version) - 1] if version and label.endswith("@" + version) else label


def _fast_descendant_counts(g: nx.DiGraph) -> dict[str, int]:
    """Approximate/exact descendant counts in O(V + E) via SCC condensation (handles cycles safely)."""
    if g.number_of_nodes() == 0:
        return {}
    if nx.is_directed_acyclic_graph(g):
        counts: dict[str, int] = {}
        for n in reversed(list(nx.topological_sort(g))):
            # For large graphs, bitsets/sets on small DAGs are fast; cap set size if huge to stay O(V+E) memory
            if g.out_degree(n) == 0:
                counts[n] = 0
            else:
                # Sum direct + unique children estimate when > 2000 nodes for O(V+E) speed
                if g.number_of_nodes() <= 2000:
                    seen: set[str] = set()
                    for succ in g.successors(n):
                        seen.add(succ)
                        if succ in _DESC_CACHE_LOCAL:
                            seen |= _DESC_CACHE_LOCAL[succ]
                    _DESC_CACHE_LOCAL[n] = seen
                    counts[n] = len(seen)
                else:
                    counts[n] = sum(1 + counts.get(s, 0) for s in g.successors(n))
        return counts

    cond = nx.condensation(g)
    scc_members = {c: cond.nodes[c]["members"] for c in cond.nodes}
    scc_counts: dict[int, int] = {}
    for c in reversed(list(nx.topological_sort(cond))):
        own = len(scc_members[c]) - 1
        scc_counts[c] = own + sum(len(scc_members[s]) + scc_counts.get(s, 0) for s in cond.successors(c))
    out: dict[str, int] = {}
    for c, members in scc_members.items():
        for m in members:
            out[m] = scc_counts[c]
    return out


_DESC_CACHE_LOCAL: dict[str, set[str]] = {}


def _compute_initial_coords(nodes: list[dict], roots: list[str]) -> dict[str, tuple[float, float]]:
    """Deterministic, O(V) layered-radial coordinates so WebGL renders instantly without layout lag."""
    by_depth: dict[int, list[dict]] = defaultdict(list)
    for n in nodes:
        by_depth[int(n.get("depth") or 0)].append(n)
    coords: dict[str, tuple[float, float]] = {}
    for d, group in by_depth.items():
        if d == 0:
            for idx, n in enumerate(group):
                angle = (2 * math.pi * idx) / max(len(group), 1)
                r = 0.0 if len(group) == 1 else 140.0
                coords[n["id"]] = (round(math.cos(angle) * r, 2), round(math.sin(angle) * r, 2))
            continue
        radius = 180.0 * d + (len(group) * 2.5 if len(group) > 40 else 0.0)
        for idx, n in enumerate(group):
            angle = (2 * math.pi * idx) / max(len(group), 1)
            coords[n["id"]] = (round(math.cos(angle) * radius, 2), round(math.sin(angle) * radius, 2))
    return coords


def dependency_payload(
    g: nx.DiGraph,
    rel: dict,
    vulnerable: dict[str, str],
    advisories: dict[str, list[str]],
    info: dict,
    fixes: dict[str, str],
    cap: Optional[int] = None,
    initial_budget: int = 400,
) -> dict:
    """Complete, uncapped node/edge payload for the interactive WebGL dependency explorer.

    - By default (``cap=None``), **all** nodes, edges, vulnerabilities, and dependency paths are preserved.
    - ``initial_budget`` advises the browser on how many priority nodes (roots + direct + vulnerable + root paths)
      to show on first paint while keeping the entire graph in Graphology for global search and lazy expansion.
    """
    _DESC_CACHE_LOCAL.clear()
    roots = roots_of(g)
    root_reach: dict[str, dict[str, int]] = {}
    depth: dict[str, int] = {}
    for r in roots:
        lengths = nx.single_source_shortest_path_length(g, r)
        root_reach[r] = lengths
        for n, d in lengths.items():
            depth[n] = min(depth.get(n, d), d)

    # Also include any disconnected components so no node is ever silently dropped
    all_comps = [n for n, a in g.nodes(data=True) if a.get("kind") == "component"]
    for n in all_comps:
        if n not in depth:
            depth[n] = 99

    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
    direct = {n for n in all_comps if any(v.startswith("direct") for v in rel.get(n, {}).values())}
    all_comps.sort(key=lambda n: (-(sev_rank[vulnerable[n]] + 1 if n in vulnerable else 0), n not in direct, -g.in_degree(n), depth[n]))

    if cap is not None:
        keep: set[str] = set(roots)
        for n in all_comps:
            if len(keep) >= cap:
                break
            keep.add(n)
            if depth[n] > 1:
                parent_root = next((r for r in roots if n in root_reach[r]), None)
                if parent_root:
                    keep |= set(nx.shortest_path(g, parent_root, n))
    else:
        keep = set(roots) | set(all_comps)

    # Compute initial visible priority set (roots + direct + vulnerable + paths) for fast adaptive first paint
    initial_visible: set[str] = set(roots)
    for n in all_comps:
        if n not in keep:
            continue
        if len(initial_visible) >= initial_budget and n not in vulnerable and n not in direct:
            continue
        initial_visible.add(n)
        if depth[n] > 1:
            parent_root = next((r for r in roots if n in root_reach[r]), None)
            if parent_root:
                initial_visible |= set(nx.shortest_path(g, parent_root, n))

    desc_counts = _fast_descendant_counts(g)
    nodes = []
    for n in keep:
        a = g.nodes[n]
        scope = info.get(n, {}).get("scope")
        nodes.append({
            "id": n,
            "label": _name(a.get("label", n), a.get("version")),
            "version": a.get("version") or "",
            "eco": a.get("ecosystem") or "",
            "kind": "root" if n in roots else ("dev" if scope == "dev" else "prod"),
            "direct": n in direct,
            "depth": depth.get(n, 0),
            "parents": g.in_degree(n),
            "desc": desc_counts.get(n, 0),
            "vuln": vulnerable.get(n, ""),
            "ids": advisories.get(n, [])[:4],
            "fix": fixes.get(n, ""),
        })

    coords = _compute_initial_coords(nodes, roots)
    for node in nodes:
        x, y = coords.get(node["id"], (0.0, 0.0))
        node["x"] = x
        node["y"] = y

    edges = [[u, v] for u, v in g.edges if u in keep and v in keep]
    return {
        "nodes": nodes,
        "edges": edges,
        "initial_visible": sorted(initial_visible & keep),
        "total": len(all_comps),
        "directs": len(direct),
        "truncated": len(all_comps) > len(keep) - len(roots),
    }


def graph_from_json(data: dict) -> nx.DiGraph:
    """Rebuild a DiGraph from ``graph_to_json`` output (used by the UI so scans can be reloaded from SQLite)."""
    g = nx.DiGraph()
    for n in data.get("nodes", []):
        n = dict(n)
        g.add_node(n.pop("id"), **n)
    for e in data.get("edges", []):
        e = dict(e)
        g.add_edge(e.pop("source"), e.pop("target"), **e)
    return g
