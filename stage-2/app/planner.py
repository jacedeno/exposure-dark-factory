"""The planner: which upgrades a day's plan makes (spec §10; stage 2, "Plans").

This is the decision logic behind the quarter's loss (spec §11), kept apart so it can be
measured and replaced without touching the rest. It reads the state and returns upgrades; it
changes nothing.

Policy. A candidate is one (deployment, package) on a deployment whose windows include the
day, that no freeze covers on the day, and which runs that package with an open exposure. For
each candidate it looks at every release newer than the running one, not yanked, that closes
at least one of those exposures. It picks the version with the highest *gain*: the weight that
version takes away over the next `HORIZON` days, minus the weight of any exposure that version
would open. When gains tie, it picks the newer version, which future advisories are least
likely to cover. Candidates are taken by gain, highest first. A `plain` upgrade takes a slot of
its own; the upgrades of another ecosystem's package to the same version share one slot, so a
candidate whose version already has a slot joins it for free, and any other is taken only
while a slot is left. Every candidate with a closing version is considered, so the plan takes
fewer than `slots` slots only when no further upgrade would close an open exposure (spec §1,
rules 3 and 4, counted in slots).

An exposure's weight on each of the next `HORIZON` days is spec §11's: the exploit flags as
they stand, and the overdue factor from the exposure's fix-by day. A short horizon measured
best. It ranks by the weight that hurts now, but still counts an exposure that becomes overdue
within the week. Modelling future exploits from `likelihood` made no measurable difference, so
the model leaves it out.
"""
from __future__ import annotations

from . import rules, versions
from .state import Advisory, Package, State

HORIZON = 7               # days of weight an upgrade is credited with


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`, at most `slots`, in the order they were chosen."""
    covering = Covering(state)
    groups: dict[tuple[str, Package], list] = {}
    for deployment_id, advisory_id in state.exposure_order():
        if state.deployments[deployment_id].in_window(day) and \
                not state.frozen(deployment_id, day):
            exposure = state.exposure(deployment_id, advisory_id)
            groups.setdefault((deployment_id, exposure.package), []).append(exposure)

    choices = []
    for (deployment_id, package), exposures in groups.items():
        best = best_target(state, covering, day, state.deployments[deployment_id].criticality,
                           package, exposures)
        if best is not None:
            gain, version, text = best
            choices.append((-gain, deployment_id, package, version, text))
    choices.sort()

    taken: set = set()            # the slots the plan takes
    upgrades = []
    for _, deployment_id, package, version, text in choices:
        slot = slot_of(deployment_id, package, version)
        if slot not in taken:
            if len(taken) == slots:
                continue
            taken.add(slot)
        upgrades.append({"deployment_id": deployment_id, "ecosystem": package[0],
                         "package": package[1], "version": text})
    return upgrades


def slot_of(deployment_id: str, package: Package, version: rules.Version) -> tuple:
    """The slot an upgrade takes (D-37): its own for a `plain` package, else the one every
    upgrade of the package to the same version shares."""
    if package[0] == versions.PLAIN:
        return deployment_id, package
    return package, version


def best_target(state: State, covering: "Covering", day: int, criticality: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                package: Package, exposures: list) -> tuple[int, rules.Version, str] | None:
    """(gain, version, text as released) of the best target that closes at least one of
    `exposures` (one deployment's open exposures on `package`), or None when none closes any."""
    running = versions.key(package[0], exposures[0].version)
    open_ids = {e.advisory_id for e in exposures}
    best_key, best_version = None, None
    for release in state.targets_newer(package, running):
        parsed, text = release.version, release.text
        inside = covering.advisories(package, parsed)
        closed = [e for e in exposures if e.advisory_id not in inside]
        if not closed:
            continue
        gain = sum(horizon_weight(state.advisories[e.advisory_id], criticality, e.fix_by, day)
                   for e in closed)
        for advisory_id in inside - open_ids:        # exposures this version would open
            advisory = state.advisories[advisory_id]
            gain -= horizon_weight(advisory, criticality,
                                   rules.fix_by(day, advisory.severity), day)
        key = (gain, parsed)
        if best_key is None or key > best_key:
            best_key, best_version = key, text
    return None if best_key is None else (best_key[0], best_key[1], best_version)


def horizon_weight(advisory: Advisory, criticality: int, due: int, day: int) -> int:
    """The weight an open exposure to `advisory` with fix-by day `due` carries over the days
    [day, day + HORIZON) (spec §11)."""
    on_time = min(HORIZON, max(0, due - day + 1))          # days t with t <= due
    late = HORIZON - on_time
    exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
    return (criticality * advisory.severity * (rules.EXPLOITED_FACTOR if exploited else 1)
            * (on_time + rules.OVERDUE_FACTOR * late))


class Covering:
    """Which of a package's advisories contain a version, computed once per plan."""

    def __init__(self, state: State):
        self.state = state
        self._found: dict[tuple[Package, rules.Version], frozenset[str]] = {}

    def advisories(self, package: Package, version: rules.Version) -> frozenset[str]:
        found = self._found.get((package, version))
        if found is None:
            found = frozenset(a for a in self.state.advisories_of.get(package, ())
                              if self.state.advisories[a].contains(version))
            self._found[(package, version)] = found
        return found
