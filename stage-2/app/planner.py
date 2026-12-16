"""The planner: which upgrades a day's plan makes (spec §10; stage 2, "Plans").

This is the decision logic behind the quarter's loss (spec §11), kept apart so it can be
measured and replaced without touching the rest. It reads the state and returns upgrades; it
changes nothing.

Candidates. A candidate is one (deployment, package) on a deployment whose windows include the
day, that no freeze covers on the day, and which runs that package with an open exposure. Its
*options* are the releases newer than the running one, not yanked, that close at least one of
those exposures. An option's *gain* is the weight it takes away over the deployment's
*horizon*, minus the weight of any exposure it would open over the same days. The horizon is
the days until the deployment's next chance (its next day in a window and under no freeze)
plus `LATER` days: a deployment patched once a week loses more by waiting than one patched
daily.

Slots. A `plain` upgrade takes a slot of its own, so a plain candidate is valued alone, at its
best option. The upgrades of another ecosystem's package to one version share a slot, so such
a slot is valued as a *group*: the package and a target version, worth the sum of the positive
gains that version brings to every candidate of the package not yet in the plan.

Choice. Plain candidates and groups are taken greedily, the highest worth first; on equal
worth the newer version wins, which future advisories are least likely to cover. A group,
once taken, upgrades every one of its candidates that gains from it; a later group of the same
package is worth only what it brings to the candidates still left. When the plan has taken
every slot, each candidate left joins the taken slot of its package that gains it the most,
for free. When no slot is worth anything any more but slots remain, every candidate left is
still upgraded, to its best option, while a slot is left for it: the plan takes fewer than
`slots` slots only when no further upgrade would close an open exposure (spec §1, rules 3 and
4, counted in slots).

An exposure's weight on each day of the horizon is spec §11's: the exploit flags as they stand,
and the overdue factor from the exposure's fix-by day. Modelling future exploits from
`likelihood` made no measurable difference in stage 1, so the model leaves it out. Measured on
world_2 (seeds 101-505 at default size, 606 at the largest size): `LATER` of 7 gave the lowest
mean loss and the best mean score of the values tried (3, 5, 7, 10), and beat stage 1's fixed
7-day horizon; smaller values suit the default size slightly better, larger ones the largest.
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field

from . import rules, versions
from .state import Advisory, Package, State

LATER = 7                 # days an exposure is taken to stay open after a missed chance
LOOKAHEAD = 14            # days searched for a deployment's next chance


def horizon(state: State, deployment_id: str, day: int) -> int:
    """The days of weight an upgrade of the deployment on `day` is credited with: the days
    until its next chance (its next day in a window and under no freeze), plus `LATER`."""
    deployment = state.deployments[deployment_id]
    gap = next((g for g in range(1, LOOKAHEAD) if deployment.in_window(day + g)
                and not state.frozen(deployment_id, day + g)), LOOKAHEAD)
    return gap + LATER


@dataclass
class Option:
    gain: int
    rank: int             # the version's place among the package's releases, oldest first
    text: str             # as released


@dataclass
class Candidate:
    deployment_id: str
    package: Package
    options: dict[int, Option] = field(default_factory=dict)       # rank -> option

    def best(self, ranks=None) -> Option | None:
        """The option with the highest gain (the newer on a tie), among `ranks` if given."""
        found = [o for r, o in self.options.items() if ranks is None or r in ranks]
        return max(found, key=lambda o: (o.gain, o.rank), default=None)


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`, taking at most `slots` slots, in the order they
    were chosen."""
    return Plan(state, day, slots).make()


class Plan:
    """One plan in the making: the candidates, the slots taken and the upgrades chosen."""

    def __init__(self, state: State, day: int, slots: int):
        self.slots = slots
        self.candidates = candidates(state, day)
        self.taken: dict[Package, set[int]] = {}      # non-plain package -> ranks with a slot
        self.used = 0
        self.chosen: list[tuple[Candidate, int]] = []    # (candidate, rank), in choice order
        self.left = {(c.deployment_id, c.package): c for c in self.candidates}

    def make(self) -> list[dict]:
        self._greedy()
        if self.used == self.slots:
            self._join_free()
        else:
            self._fill()
        return [{"deployment_id": c.deployment_id, "ecosystem": c.package[0],
                 "package": c.package[1], "version": c.options[rank].text}
                for c, rank in self.chosen]

    # ---- the greedy choice -------------------------------------------------------------

    def _greedy(self) -> None:
        heap = []
        members: dict[tuple[Package, int], list[Candidate]] = {}
        for candidate in self.candidates:
            if candidate.package[0] == versions.PLAIN:
                best = candidate.best()
                if best.gain > 0:
                    heap.append((-best.gain, candidate.package, -best.rank,
                                 candidate.deployment_id))
            else:
                for rank, option in candidate.options.items():
                    if option.gain > 0:
                        members.setdefault((candidate.package, rank), []).append(candidate)
        for (package, rank), group in members.items():
            heap.append((-self._worth(group, rank), package, -rank, ""))
        heapq.heapify(heap)

        while heap and self.used < self.slots:
            worth, package, rank, deployment_id = heapq.heappop(heap)
            if deployment_id:                                  # a plain candidate
                self._upgrade(self.left[(deployment_id, package)], -rank)
                self.used += 1
                continue
            group = members[(package, -rank)]
            now = self._worth(group, -rank)
            if now <= 0:
                continue
            if now != -worth:                                  # others took some: re-rank
                heapq.heappush(heap, (-now, package, rank, ""))
                continue
            self.taken.setdefault(package, set()).add(-rank)
            self.used += 1
            for candidate in group:
                if self._is_left(candidate) and candidate.options[-rank].gain > 0:
                    self._upgrade(candidate, -rank)

    def _worth(self, group: list[Candidate], rank: int) -> int:
        return sum(c.options[rank].gain for c in group if self._is_left(c))

    # ---- after the greedy choice -------------------------------------------------------

    def _join_free(self) -> None:
        """Every slot is taken: each candidate left joins the best taken slot that gains it."""
        for candidate in self.candidates:
            if not self._is_left(candidate) or candidate.package[0] == versions.PLAIN:
                continue
            best = candidate.best(self.taken.get(candidate.package, ()))
            if best is not None and best.gain > 0:
                self._upgrade(candidate, best.rank)

    def _fill(self) -> None:
        """Slots remain and none is worth anything: upgrade every candidate left (rule 4),
        the highest gain first, while a slot is left for it."""
        left = [c for c in self.candidates if self._is_left(c)]
        left.sort(key=lambda c: (-c.best().gain, c.deployment_id, c.package))
        for candidate in left:
            free = candidate.best(self.taken.get(candidate.package, ())) \
                if candidate.package[0] != versions.PLAIN else None
            best = candidate.best()
            if free is not None and free.gain >= best.gain:
                self._upgrade(candidate, free.rank)
                continue
            if self.used == self.slots:
                if free is not None and free.gain > 0:
                    self._upgrade(candidate, free.rank)
                continue
            if candidate.package[0] != versions.PLAIN:
                self.taken.setdefault(candidate.package, set()).add(best.rank)
            self.used += 1
            self._upgrade(candidate, best.rank)

    # ---- bookkeeping -------------------------------------------------------------------

    def _is_left(self, candidate: Candidate) -> bool:
        return (candidate.deployment_id, candidate.package) in self.left

    def _upgrade(self, candidate: Candidate, rank: int) -> None:
        del self.left[(candidate.deployment_id, candidate.package)]
        self.chosen.append((candidate, rank))


def candidates(state: State, day: int) -> list[Candidate]:
    """Every candidate of the plan for `day` with at least one option, in (deployment,
    package) order."""
    covering = Covering(state)
    exposures_of: dict[tuple[str, Package], list] = {}
    for deployment_id, advisory_id in state.exposure_order():
        if state.deployments[deployment_id].in_window(day) and \
                not state.frozen(deployment_id, day):
            exposure = state.exposure(deployment_id, advisory_id)
            exposures_of.setdefault((deployment_id, exposure.package), []).append(exposure)
    found = []
    for (deployment_id, package), exposures in sorted(exposures_of.items()):
        candidate = Candidate(deployment_id, package)
        criticality = state.deployments[deployment_id].criticality
        days = horizon(state, deployment_id, day)
        running = versions.key(package[0], exposures[0].version)
        open_ids = {e.advisory_id for e in exposures}
        ranks = state.releases.get(package, [])
        for release in state.targets_newer(package, running):
            inside = covering.advisories(package, release.version)
            closed = [e for e in exposures if e.advisory_id not in inside]
            if not closed:
                continue
            gain = sum(horizon_weight(state.advisories[e.advisory_id], criticality, e.fix_by,
                                      day, days) for e in closed)
            for advisory_id in inside - open_ids:          # exposures this version would open
                advisory = state.advisories[advisory_id]
                gain -= horizon_weight(advisory, criticality,
                                       rules.fix_by(day, advisory.severity), day, days)
            rank = covering.rank(package, ranks, release.version)
            candidate.options[rank] = Option(gain, rank, release.text)
        if candidate.options:
            found.append(candidate)
    return found


def horizon_weight(advisory: Advisory, criticality: int, due: int, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                   days: int) -> int:
    """The weight an open exposure to `advisory` with fix-by day `due` carries over the days
    [day, day + days) (spec §11)."""
    on_time = min(days, max(0, due - day + 1))             # days t with t <= due
    late = days - on_time
    exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
    return (criticality * advisory.severity * (rules.EXPLOITED_FACTOR if exploited else 1)
            * (on_time + rules.OVERDUE_FACTOR * late))


class Covering:
    """Which of a package's advisories contain a version, and where a version sits among the
    package's releases; computed once per plan."""

    def __init__(self, state: State):
        self.state = state
        self._found: dict[tuple[Package, rules.Version], frozenset[str]] = {}
        self._ranks: dict[Package, dict[rules.Version, int]] = {}

    def advisories(self, package: Package, version: rules.Version) -> frozenset[str]:
        found = self._found.get((package, version))
        if found is None:
            found = frozenset(a for a in self.state.advisories_of.get(package, ())
                              if self.state.advisories[a].contains(version))
            self._found[(package, version)] = found
        return found

    def rank(self, package: Package, releases: list, version: rules.Version) -> int:
        ranks = self._ranks.get(package)
        if ranks is None:
            ranks = self._ranks[package] = {v: i for i, v in enumerate(releases)}
        return ranks[version]
