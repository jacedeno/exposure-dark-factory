"""Requirements between the packages a deployment runs (spec stage 3, "Top-level packages";
D-54, D-55). Pure functions, no state.

An edge P -> Q exists when the deployment runs both and the release of the version it runs of
P lists Q, whether or not the requirement holds. A package is *top-level* when no edge enters
it. `via` of a package is the names of the top-level packages it can be reached from,
including itself when it is top-level, in package order.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable

Package = tuple[str, str]          # (ecosystem, name)


def edges(running: Iterable[Package],
          requires: Callable[[Package], Iterable[Package]]) -> dict[Package, list[Package]]:
    """Each package's edges among `running`; `requires(p)` names the packages the release p
    runs lists."""
    run = set(running)
    return {p: sorted({q for q in requires(p) if q in run and q != p}) for p in sorted(run)}


def via(graph: dict[Package, list[Package]]) -> dict[Package, tuple[str, ...]]:
    """Every package's top-level packages (D-55)."""
    entered = {q for targets in graph.values() for q in targets}
    found: dict[Package, set[str]] = {p: set() for p in graph}
    for top in graph:
        if top in entered:
            continue
        seen, stack = {top}, [top]
        while stack:
            for q in graph[stack.pop()]:
                if q not in seen:
                    seen.add(q)
                    stack.append(q)
        for p in seen:
            found[p].add(top[1])
    return {p: tuple(sorted(names)) for p, names in found.items()}
