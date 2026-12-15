"""The planner: which upgrades a day's plan makes (spec §10).

This is the decision logic behind the quarter's loss (spec §11), kept apart so it can be
measured and replaced without touching the rest. It reads the state and returns upgrades; it
changes nothing.

The policy here is spec §14's starting policy, exactly.
"""
from __future__ import annotations

from . import rules
from .state import State


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`, at most `slots`, in the order they were chosen."""
    candidates = []
    for deployment_id, advisory_id in state.exposure_order():
        deployment = state.deployments[deployment_id]
        if not deployment.in_window(day):
            continue
        exposure = state.exposure(deployment_id, advisory_id)
        target = oldest_closer(state, exposure.package, exposure.version,
                               state.advisories[advisory_id])
        if target is None:
            continue
        candidates.append((-state.weight(exposure, day), deployment_id, advisory_id,
                           exposure.package, target))
    candidates.sort()

    upgrades, planned = [], set()
    for _, deployment_id, _, package, target in candidates:
        if len(upgrades) >= slots:
            break
        if (deployment_id, package) in planned:
            continue
        planned.add((deployment_id, package))
        upgrades.append({"deployment_id": deployment_id, "package": package, "version": target})
    return upgrades


def oldest_closer(state: State, package: str, running: str, advisory) -> str | None:
    """The oldest released version newer than `running` outside every range of `advisory`."""
    for parsed, text in state.releases_newer(package, rules.parse_version(running)):
        if not advisory.contains(parsed):
            return text
    return None
