"""The planner: which upgrades a day's plan makes (spec §10; stage 2, "Plans"; stage 3, "Plans").

This is the decision logic behind the quarter's loss (spec §11), kept apart so it can be
measured and replaced without touching the rest. It reads the state and returns upgrades; it
changes nothing. Rule 3 with requirements and the exact search for sets of upgrades are in
`bundles`; this module only decides which allowed sets to take.

Sites. Every deployment whose windows include the day, that no freeze covers on the day, and
that has an open exposure is a site (`bundles.Site`).

Bundles. Requirements turn single upgrades into bundles: an exposure on a library may close
only when its clients move too. For every open exposure's package X on a site, the bundle is a
set of upgrades of that site that moves X to a version closing one of its exposures and that
rule 3 allows (`bundles.Site.find`): the versions of X are tried in the order of what each
gains alone (the newer on a tie), the first set found is made cheaper for a bounded number of
search steps (`bundles.IMPROVE`), and for the greedy choice a search that finds nothing within
`LOOK` steps gives up. A bundle's *gain* is the sum of its upgrades' gains. An upgrade's gain
is the weight it takes away over the site's *horizon*, minus the weight of any exposure it
would open over the same days. The horizon is the days until the deployment's next chance
(its next day in a window and under no freeze) plus `LATER` days: a deployment patched once a
week loses more by waiting than one patched daily.

Slots. A `plain` upgrade takes a slot of its own; the upgrades of another ecosystem's package
to one version share a slot. Bundles made only of such shared upgrades are valued as a
*group*: every site's bundle with the same upgrades, worth the sum of their gains, at the cost
of the slots of those upgrades not taken yet. A bundle with a plain upgrade is valued alone.

Choice. Groups and lone bundles are taken greedily, the highest worth per slot first (a bundle
whose slots are all taken already is free and goes first). When a site already has upgrades in
the plan, a bundle for it is taken only if rule 3 still allows it with them. When the plan has
taken every slot, each exposure left takes the best bundle that costs no slot. While slots
remain, every exposure left is tried again with the exact search (no step limit) and a bundle
that fits is added, until a whole pass adds nothing: the plan takes fewer than `slots` slots
only when no set of upgrades of one deployment that rule 3 allows would close an open exposure
(rule 4 as stage 3 states it). The step limits only choose among bundles, so they bound the
plan's time (D-69) without touching rule 4.

An exposure's weight on each day of the horizon is spec §11's: the exploit flags as they stand,
and the overdue factor from the exposure's fix-by day. Modelling future exploits from
`likelihood` made no measurable difference in stage 1, so the model leaves it out. `LATER` of 7
gave the lowest mean loss on world_2; it is kept until the stage-3 objective is measured.

Measured on world_3 (correctness delivery; seeds 101 and 606 at the largest size, each under
`standard`, `shared` and `staggered`): every quarter played to the end with `audit` passing,
slowest request 0.332 s.
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass

from . import bundles, rules, versions
from .state import Advisory, Package, Release, State

LATER = 7                 # days an exposure is taken to stay open after a missed chance
LOOKAHEAD = 14            # days searched for a deployment's next chance
LOOK = 300                # search steps the greedy choice spends finding one bundle


def horizon(state: State, deployment_id: str, day: int) -> int:
    """The days of weight an upgrade of the deployment on `day` is credited with: the days
    until its next chance (its next day in a window and under no freeze), plus `LATER`."""
    deployment = state.deployments[deployment_id]
    gap = next((g for g in range(1, LOOKAHEAD) if deployment.in_window(day + g)
                and not state.frozen(deployment_id, day + g)), LOOKAHEAD)
    return gap + LATER


def make_plan(state: State, day: int, slots: int) -> list[dict]:
    """The upgrades of the plan for `day`, taking at most `slots` slots, in the order they
    were chosen."""
    return Plan(state, day, slots).make()


@dataclass
class Bundle:
    deployment_id: str
    upgrades: tuple[tuple[Package, Release], ...]
    gain: int

    @property
    def shared(self) -> bool:
        return all(p[0] != versions.PLAIN for p, _ in self.upgrades)

    def slots(self) -> frozenset:
        return frozenset((p, r.version) for p, r in self.upgrades)


class Plan:  # pylint: disable=too-many-instance-attributes
    """One plan in the making: the sites, the slots taken and the upgrades chosen."""

    def __init__(self, state: State, day: int, slots: int):
        self.state, self.day, self.slots = state, day, slots
        self.taken: set[tuple[Package, tuple]] = set()      # shared (package, version) slots
        self.used = 0
        self.chosen: list[tuple[str, Package, Release]] = []
        self.sites = {d: bundles.Site(state, d, {}, self.taken) for d in sites(state, day)}
        self.gains = Gains(state, day)

    def make(self) -> list[dict]:
        self._greedy()
        if self.used < self.slots:
            self._fill()
        else:
            self._join_free()
        return [{"deployment_id": d, "ecosystem": p[0], "package": p[1], "version": r.text}
                for d, p, r in self.chosen]

    # ---- the greedy choice -------------------------------------------------------------

    def _greedy(self) -> None:
        groups: dict[object, list[Bundle]] = {}
        for site in self.sites.values():
            for bundle in self._bundles(site, self.slots, LOOK):
                if bundle.gain > 0:
                    key = bundle.slots() if bundle.shared else (bundle.deployment_id,
                                                                 bundle.slots())
                    groups.setdefault(key, []).append(bundle)
        ordered = list(groups.values())         # sites and bundles in order: deterministic
        heap = [(_rank(*self._value(group)), number) for number, group in enumerate(ordered)]
        heapq.heapify(heap)
        while heap and self.used < self.slots:
            rank, number = heapq.heappop(heap)
            group = ordered[number]
            worth, cost = self._value(group)
            if worth <= 0 or cost > self.slots - self.used:
                continue
            if _rank(worth, cost) != rank:                  # others changed it: re-rank
                heapq.heappush(heap, (_rank(worth, cost), number))
                continue
            for bundle in group:
                if self._fits(bundle):
                    self._take(bundle)

    def _value(self, group: list[Bundle]) -> tuple[int, int]:
        """What taking a group now is worth, and the slots it takes."""
        worth, slots, plain = 0, set(), 0
        for bundle in group:
            if self._fits(bundle):
                worth += bundle.gain
                for package, release in bundle.upgrades:
                    if package[0] == versions.PLAIN:
                        plain += 1
                    elif (package, release.version) not in self.taken:
                        slots.add((package, release.version))
        return worth, plain + len(slots)

    def _fits(self, bundle: Bundle) -> bool:
        """Whether rule 3 allows the bundle added to its site's upgrades in the plan."""
        site = self.sites[bundle.deployment_id]
        if any(p in site.fixed for p, _ in bundle.upgrades):
            return False
        return not site.fixed or site.holds(dict(bundle.upgrades))

    # ---- after the greedy choice -------------------------------------------------------

    def _join_free(self) -> None:
        """Every slot is taken: each exposure left takes its best bundle that costs no slot."""
        for site in self.sites.values():
            for bundle in sorted(self._bundles(site, 0), key=lambda b: -b.gain):
                if bundle.gain > 0 and self._fits(bundle):
                    self._take(bundle)

    def _fill(self) -> None:
        """Slots remain: add the cheapest closing bundle of each exposure left (the highest
        gain first among its versions) while it fits, until a whole pass adds nothing. The
        last pass is the exact rule-4 check."""
        empty: dict[str, tuple[int, int]] = {}      # site -> what it was when nothing fitted
        added = True
        while added and self.used < self.slots:
            added = False
            for site in self.sites.values():
                if empty.get(site.deployment_id) == self._looks(site):
                    continue          # unchanged, and slots only get fewer: still nothing
                took = False
                for bundle in self._bundles(site, self.slots - self.used):
                    if self.used >= self.slots:
                        return
                    if self._fits(bundle) and self._cost(bundle) <= self.slots - self.used:
                        self._take(bundle)
                        took = added = True
                if not took:
                    empty[site.deployment_id] = self._looks(site)

    def _looks(self, site: bundles.Site) -> tuple[int, int]:
        """What a site's search depends on besides the free slots: its upgrades in the plan
        and the taken slots of packages it runs (both only grow)."""
        return len(site.fixed), sum(1 for package, _ in self.taken if package in site.running)

    # ---- bundles -----------------------------------------------------------------------

    def _bundles(self, site: bundles.Site, budget: int, look: int | None = None) -> list[Bundle]:
        """For each open exposure's package with no upgrade yet, the cheapest bundle within
        `budget` slots that moves it to a version closing one of its exposures; among equally
        cheap ones, the version whose upgrade alone gains most (the newer on a tie). With
        `look` set, a search that takes more steps gives up (the greedy choice only); without
        it, the search is exact."""
        found = []
        deployment_id = site.deployment_id
        for package, exposures in self.gains.exposed(deployment_id).items():
            if package in site.fixed:
                continue
            closing = [r for r in reversed(site.options(package))
                       if self.gains.closes(exposures, package, r)]
            closing.sort(key=lambda r, p=package: -self.gains.gain(deployment_id, p, r))
            result = site.find(package, closing, budget, look=look)
            if result is not None:
                found.append(Bundle(deployment_id, result.upgrades, sum(
                    self.gains.gain(deployment_id, p, r) for p, r in result.upgrades)))
        return found

    def _cost(self, bundle: Bundle) -> int:
        site = self.sites[bundle.deployment_id]
        return sum(site.cost(p, r) for p, r in bundle.upgrades)

    def _take(self, bundle: Bundle) -> None:
        site = self.sites[bundle.deployment_id]
        for package, release in bundle.upgrades:
            if package[0] == versions.PLAIN:
                self.used += 1
            elif (package, release.version) not in self.taken:
                self.taken.add((package, release.version))
                self.used += 1
            site.fixed[package] = release
            self.chosen.append((bundle.deployment_id, package, release))


def _rank(worth: int, cost: int) -> tuple:
    """Heap order: free groups first, then the highest worth per slot."""
    return (0, -worth) if cost == 0 else (1, -worth / cost)


def sites(state: State, day: int) -> list[str]:
    """The deployments a plan for `day` may upgrade that have an open exposure, in order."""
    return [d for d in sorted(state.deployments)
            if state.exposures[d] and state.deployments[d].in_window(day)
            and not state.frozen(d, day)]


class Gains:
    """The gain of an upgrade on a deployment, worked out once per plan."""

    def __init__(self, state: State, day: int):
        self.state, self.day = state, day
        self._exposed: dict[str, dict[Package, list]] = {}
        self._gains: dict[tuple[str, Package, tuple], int] = {}
        self._covering: dict[tuple[Package, tuple], frozenset[str]] = {}
        self._horizons: dict[str, int] = {}

    def exposed(self, deployment_id: str) -> dict[Package, list]:
        """The deployment's open exposures by package, in package order."""
        found = self._exposed.get(deployment_id)
        if found is None:
            found = {}
            for e in sorted(self.state.exposures[deployment_id].values(),
                            key=lambda e: e.advisory_id):
                found.setdefault(e.package, []).append(e)
            found = self._exposed[deployment_id] = dict(sorted(found.items()))
        return found

    def covering(self, package: Package, version: tuple) -> frozenset[str]:
        found = self._covering.get((package, version))
        if found is None:
            found = self._covering[(package, version)] = frozenset(
                a for a in self.state.advisories_of.get(package, ())
                if self.state.advisories[a].contains(version))
        return found

    def closes(self, exposures: list, package: Package, release: Release) -> bool:
        inside = self.covering(package, release.version)
        return any(e.advisory_id not in inside for e in exposures)

    def gain(self, deployment_id: str, package: Package, release: Release) -> int:
        """The weight an upgrade takes away over the horizon, less what it would open."""
        key = (deployment_id, package, release.version)
        found = self._gains.get(key)
        if found is None:
            found = self._gains[key] = self._gain(deployment_id, package, release)
        return found

    def _gain(self, deployment_id: str, package: Package, release: Release) -> int:
        days = self._horizons.get(deployment_id)
        if days is None:
            days = self._horizons[deployment_id] = horizon(self.state, deployment_id,
                                                           self.day)
        criticality = self.state.deployments[deployment_id].criticality
        exposures = self.exposed(deployment_id).get(package, [])
        inside = self.covering(package, release.version)
        gain = sum(horizon_weight(self.state.advisories[e.advisory_id], criticality, e.fix_by,
                                  self.day, days)
                   for e in exposures if e.advisory_id not in inside)
        for advisory_id in inside - {e.advisory_id for e in exposures}:   # would open
            advisory = self.state.advisories[advisory_id]
            gain -= horizon_weight(advisory, criticality,
                                   rules.fix_by(self.day, advisory.severity), self.day, days)
        return gain


def horizon_weight(advisory: Advisory, criticality: int, due: int, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                   days: int) -> int:
    """The weight an open exposure to `advisory` with fix-by day `due` carries over the days
    [day, day + days) (spec §11)."""
    on_time = min(days, max(0, due - day + 1))             # days t with t <= due
    late = days - on_time
    exploited = advisory.exploited_day is not None and advisory.exploited_day <= day
    return (criticality * advisory.severity * (rules.EXPLOITED_FACTOR if exploited else 1)
            * (on_time + rules.OVERDUE_FACTOR * late))
