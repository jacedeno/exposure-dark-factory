"""The planner: which upgrades a day's plan makes (spec §10; stage 2, "Plans"; stage 3, "Plans";
stage 4, "Accepted risk", D-87, D-92, D-93).

This is the decision logic behind the quarter's loss (spec §11), kept apart so it can be
measured and replaced without touching the rest. It reads the state and returns upgrades; it
changes nothing. Rule 3 with requirements and the exact search for sets of upgrades are in
`bundles`; this module only decides which allowed sets to take.

Sites. Every deployment whose windows include the day, that no freeze covers on the day, and
that has an open exposure is a site (`bundles.Site`).

Bundles. Requirements turn single upgrades into bundles: an exposure on a library may close
only when its clients move too. For an open exposure's package X on a site, a bundle is a set
of upgrades of that site that moves X to a version closing one of its exposures and that rule
3 allows (`bundles.Site.find`); the first set found is made cheaper for a bounded number of
search steps (`bundles.IMPROVE`). The greedy choice makes a bundle for each of the `STARTS`
kinds of closing version of X (`bundles.Site.distinct`) that gain most alone, and gives up a
search that finds nothing within `LOOK` steps. A bundle's *gain* is the sum of its upgrades'
gains. An upgrade's gain is the weight it takes away over the site's *horizon*, minus the
weight of any exposure it would open over the same days. The horizon is the days until the
deployment's next chance (its next day in a window and under no freeze) plus `LATER` days: a
deployment patched once a week loses more by waiting than one patched daily.

Slots. A `plain` upgrade takes a slot of its own; the upgrades of another ecosystem's package
to one version share a slot. A shared bundle is valued as part of a *group*: the bundles of
every site that start with the same upgrade (X to the same version), since they share at least
that slot and, mostly, the slots of the clients that move with it. A group's worth is the sum of
its bundles' gains, its cost the slots of their upgrades not taken yet. Only the part of a
group with the best worth per slot is taken at once: its bundles, highest gain first, as many
as give the most per slot within the free slots; the rest stays in the group. A bundle with a
plain upgrade is valued alone.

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
the severity as it stands, and the overdue factor from the fix-by day that severity gives; it
is 0 on the days an acceptance covers (D-91), so closing an accepted exposure is worth only the
days after its `until`. Rule 4 counts only exposures open now and not accepted on the plan's
day (D-92): the exact pass tries those alone. A plan reads what the service knows when it
answers (D-87). Modelling future exploits from `likelihood` made no measurable difference in
stage 1, so the model leaves it out.

Evidence (D-93). The service learns whether a planned upgrade was carried out only from later
scans (`Evidence`). An upgrade planned in the last `LOOKBACK` days that no scan since shows done
is *pending*: either the scan comes late or it failed. Planning it again would mostly spend a
slot on an upgrade already made, so its gain counts only `PENDING` of its worth. A team none of
whose upgrades in its latest plan of the last `BLOCK_DAYS` days is done (at least `BLOCK_MIN` of
them) is taken as unable to carry out upgrades for now, and its upgrades count `BLOCKED` of their
worth. Both only reorder the greedy choice: the gains stay positive, and the exact pass of rule 4
is unchanged.

Measured in stage 3 on world_3, the 18 quarters of the stage-3 brief (§5), against delivery 1 (bundles
grouped only when their upgrades were identical, one bundle per package, `LATER` 7): grouping
by the starting upgrade gave -10.1 % mean loss, taking the best part of a group -0.6 % more,
two start versions per package -0.4 % more and fewer searches than all of them (one alone was
worse than delivery 1), `LATER` 10 to 14 about -0.25 % more (also on seeds 11, 22, 33, 44);
`LOOK` (100 to 3000) and `IMPROVE` (up to 2000) changed nothing.

Measured in stage 4 on world_4, the 24 quarters of the stage-4 brief (§5), against delivery 2:
the evidence gave -9.4 % mean loss (every quarter better; -11.8 % and -10.9 % on seeds 11..44
and 55..77 under the four profiles). `PENDING` 0.6 gave -6.6 %, 0.3 -8.9 %, 0.05..0.15 -9.3..-9.5 %,
and 0 -6.1 % (pending upgrades never chosen first); counting pending upgrades as old only after
2..7 days, or blocking teams only on scans that show failures, was worse. `BLOCKED` 0 to 0.5,
`BLOCK_DAYS` 2 to 5, `BLOCK_MIN` 1 to 3, `LOOKBACK` 7 to 28, `LATER` 8 to 20 and `STARTS` 3 moved
the mean by less than 0.3 % either way, or made it worse.
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass

from . import bundles, rules, versions
from .state import Advisory, Package, Release, State

LATER = 12                # days an exposure is taken to stay open after a missed chance
LOOKAHEAD = 14            # days searched for a deployment's next chance
LOOK = 300                # search steps the greedy choice spends finding one bundle
STARTS = 2                # versions per package the greedy choice makes bundles for
PENDING = 0.15            # worth kept by an upgrade planned before and not seen carried out
BLOCKED = 0.1             # worth kept by upgrades of a team that carried out none lately
BLOCK_DAYS = 3            # how many days back a team's failures are evidence
BLOCK_MIN = 2             # upgrades of one plan a team must have failed to be taken as blocked
LOOKBACK = 14             # days of plans read for upgrades not seen carried out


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
            for bundle in self._bundles(site, self.slots, LOOK, STARTS):
                if bundle.gain > 0:
                    groups.setdefault(self._group(bundle), []).append(bundle)
        ordered = list(groups.values())         # sites and bundles in order: deterministic
        heap = []
        for number, group in enumerate(ordered):
            worth, cost, _ = self._value(group)
            if worth > 0:
                heap.append((_rank(worth, cost), number))
        heapq.heapify(heap)
        while heap and self.used < self.slots:
            rank, number = heapq.heappop(heap)
            worth, cost, members = self._value(ordered[number])
            if worth <= 0:
                continue
            if _rank(worth, cost) != rank:                  # others changed it: re-rank
                heapq.heappush(heap, (_rank(worth, cost), number))
                continue
            for bundle in members:
                if self._fits(bundle):          # two of one site's bundles may overlap
                    self._take(bundle)
            heapq.heappush(heap, (rank, number))            # what is left of it, if any

    @staticmethod
    def _group(bundle: Bundle):
        """A shared bundle joins the group of its first upgrade (the exposure's package and
        version), on every site; a plain one is alone."""
        if not bundle.shared:
            return bundle.deployment_id, bundle.slots()
        package, release = bundle.upgrades[0]
        return package, release.version

    def _value(self, group: list[Bundle]) -> tuple[int, int, list[Bundle]]:
        """Which of a group's bundles to take now, what they are worth and the slots they
        take: of the bundles that still fit, the highest gains first, as many as give the
        best worth per slot within the free slots."""
        fitting = sorted((b for b in group if self._fits(b)), key=lambda b: -b.gain)
        free = self.slots - self.used
        best, worth, slots, plain = (None, 0, 0, 0), 0, set(), 0
        for count, bundle in enumerate(fitting, start=1):
            worth += bundle.gain
            for package, release in bundle.upgrades:
                if package[0] == versions.PLAIN:
                    plain += 1
                elif (package, release.version) not in self.taken:
                    slots.add((package, release.version))
            cost = plain + len(slots)
            if cost > free or bundle.gain <= 0:
                break
            if best[0] is None or _rank(worth, cost) < best[0]:
                best = (_rank(worth, cost), worth, cost, count)
        return best[1], best[2], fitting[:best[3]]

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
                for bundle in self._bundles(site, self.slots - self.used, owed=True):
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

    def _bundles(self, site: bundles.Site, budget: int, look: int | None = None,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 starts: int | None = None, owed: bool = False) -> list[Bundle]:
        """For each open exposure's package with no upgrade yet, a bundle within `budget`
        slots that moves it to a version closing one of its exposures, the versions tried in
        the order of what each gains alone (the newer on a tie). With `starts` set, one
        bundle for each of that many kinds of version (`bundles.Site.distinct`) instead. With
        `look` set, a search that takes more steps gives up (the greedy choice only); without
        it, the search is exact. With `owed`, only exposures not accepted on the plan's day
        are tried (the ones rule 4 counts, D-92)."""
        found = []
        deployment_id = site.deployment_id
        exposed = (self.gains.owed if owed else self.gains.exposed)(deployment_id)
        for package, exposures in exposed.items():
            if package in site.fixed:
                continue
            closing = [r for r in reversed(site.options(package))
                       if self.gains.closes(exposures, package, r)]
            closing.sort(key=lambda r, p=package: -self.gains.gain(deployment_id, p, r))
            if not starts:          # a start dearer than the budget finds nothing: skip it
                closing = [r for r in closing if site.cost(package, r) <= budget]
                if not closing:
                    continue
            for tried in ([[r] for r in site.distinct(package, closing, starts)]
                          if starts else [closing]):
                result = site.find(package, tried, budget, look=look)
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
        self._owed: dict[str, dict[Package, list]] = {}
        self._gains: dict[tuple[str, Package, tuple], int] = {}
        self._covering: dict[tuple[Package, tuple], frozenset[str]] = {}
        self._horizons: dict[str, int] = {}
        self._weights: dict[tuple[str, Package], list[tuple[str, int]]] = {}
        self._opening: dict[tuple[str, int, int], int] = {}
        self.evidence = Evidence(state, day)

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

    def owed(self, deployment_id: str) -> dict[Package, list]:
        """The deployment's open exposures not accepted on the day (D-92), by package."""
        found = self._owed.get(deployment_id)
        if found is None:
            found = self._owed[deployment_id] = {}
            for package, exposures in self.exposed(deployment_id).items():
                kept = [e for e in exposures
                        if self.state.accepted_until(e.key, self.day) is None]
                if kept:
                    found[package] = kept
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
            found = self._gains[key] = self._gain(deployment_id, package, release) * \
                self.evidence.trust(deployment_id, package)
        return found

    def _gain(self, deployment_id: str, package: Package, release: Release) -> int:
        days = self._horizon(deployment_id)
        criticality = self.state.deployments[deployment_id].criticality
        weights = self._held_weights(deployment_id, package)
        inside = self.covering(package, release.version)
        gain = sum(weight for advisory_id, weight in weights if advisory_id not in inside)
        for advisory_id in inside - {a for a, _ in weights}:            # would open
            key = (advisory_id, criticality, days)
            found = self._opening.get(key)
            if found is None:
                advisory = self.state.advisories[advisory_id]
                found = self._opening[key] = horizon_weight(
                    advisory, criticality, rules.fix_by(self.day, advisory.severity), self.day,
                    days)
            gain -= found
        return gain

    def _horizon(self, deployment_id: str) -> int:
        days = self._horizons.get(deployment_id)
        if days is None:
            days = self._horizons[deployment_id] = horizon(self.state, deployment_id,
                                                           self.day)
        return days

    def _held_weights(self, deployment_id: str, package: Package) -> list[tuple[str, int]]:
        """The deployment's open exposures of the package and the weight each carries over
        the horizon."""
        key = (deployment_id, package)
        found = self._weights.get(key)
        if found is None:
            state, days = self.state, self._horizon(deployment_id)
            criticality = state.deployments[deployment_id].criticality
            found = self._weights[key] = [
                (e.advisory_id, horizon_weight(state.advisories[e.advisory_id], criticality,
                                               state.due(e, self.day), self.day, days,
                                               state.accepted_until(e.key, self.day)))
                for e in self.exposed(deployment_id).get(package, [])]
        return found


def horizon_weight(advisory: Advisory, criticality: int, due: int, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                   days: int, until: int | None = None) -> int:
    """The weight an open exposure to `advisory` with fix-by day `due`, accepted up to
    `until` (if any), carries over the days [day, day + days) (spec §11, D-91)."""
    start, end = (day if until is None else max(day, until + 1)), day + days
    if start >= end:
        return 0
    on_time = max(0, min(end, due + 1) - start)             # days t with t <= due
    late = end - start - on_time
    exploited = advisory.exploited_on(day)
    return (criticality * advisory.severity * (rules.EXPLOITED_FACTOR if exploited else 1)
            * (on_time + rules.OVERDUE_FACTOR * late))


class Evidence:
    """What the plans already answered and the scans since say about whether upgrades are
    carried out (D-93). An upgrade planned on day p is *done* once the deployment runs the
    version or newer, *failed* once a scan dated after p shows it older, and *pending* until
    then (the latest plan that named the pair decides)."""

    def __init__(self, state: State, day: int):
        self.pending: set[tuple[str, Package]] = set()
        self.blocked: set[str] = set()
        seen: set[tuple[str, Package]] = set()
        judged: set[str] = set()
        for planned in sorted((p for p in state.plans if day - LOOKBACK <= p < day),
                              reverse=True):
            done: dict[str, list[str]] = {}
            for upgrade in state.plans[planned]["upgrades"]:
                deployment = state.deployments[upgrade["deployment_id"]]
                package = (upgrade["ecosystem"], upgrade["package"])
                latest = deployment.latest
                running = latest.keys.get(package) if latest is not None else None
                made = running is not None and \
                    running >= versions.key(package[0], upgrade["version"])
                key = (deployment.deployment_id, package)
                if made:
                    outcome = "done"
                elif latest is None or latest.day <= planned:
                    outcome = "pending"
                    if key not in seen:
                        self.pending.add(key)
                else:
                    outcome = "failed"
                seen.add(key)
                done.setdefault(deployment.team_id, []).append(outcome)
            if planned >= day - BLOCK_DAYS:
                for team, outcomes in done.items():
                    if team not in judged and len(outcomes) >= BLOCK_MIN:
                        judged.add(team)
                        if "done" not in outcomes:
                            self.blocked.add(team)
        self.team_of = {d: deployment.team_id for d, deployment in state.deployments.items()}

    def trust(self, deployment_id: str, package: Package) -> float:
        """The share of an upgrade's worth to count."""
        found = BLOCKED if self.team_of[deployment_id] in self.blocked else 1.0
        return found * (PENDING if (deployment_id, package) in self.pending else 1.0)
