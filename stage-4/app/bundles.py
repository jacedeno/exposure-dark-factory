"""Rule 3 for one deployment's upgrades taken together, and the exact search for a set of
upgrades that rule 3 allows (spec stage 3, "Plans"; D-64..D-67).

A `Site` is one deployment while one plan is made: what it runs, the upgrades the plan already
has for it (`fixed`), and the slots the plan has taken. A *set* is a mapping package -> release
of new upgrades of packages the deployment runs that have no upgrade yet.

Rule 3 with requirements (D-64): with U = fixed + set carried out together, every requirement
of an upgraded package's new release holds, and every requirement on an upgraded package by a
package the deployment then runs holds. Requirements between two packages that are not upgraded
are not checked.

The search (D-66) starts from one or more upgrades and repeatedly takes the requirements the
set breaks. Each broken requirement has one side that is fixed (an upgrade in U) and one side
that is not upgraded yet; the only way to repair it is to upgrade that side to a version that
makes it hold, so the search branches over exactly those versions. A requirement whose both
sides are upgraded, or which names a package the deployment does not run, cannot be repaired.
Every valid superset of the start is therefore reached, and a branch is left out only when it
already costs more slots than the budget (D-67): whether a set exists is decided exactly, with
no limit on the steps taken. Once a set is found, a bounded number of further steps looks for
a cheaper one; that only chooses among sets, it never decides that there is none.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass

from . import rules, versions
from .state import Package, Release, State

Upgrades = dict[Package, Release]
IMPROVE = 200             # search steps spent making a found set cheaper


@dataclass(frozen=True)
class Found:
    """A set of new upgrades and the slots it takes beyond the plan."""
    cost: int
    upgrades: tuple[tuple[Package, Release], ...]      # in the order they were added


class Dead(Exception):
    """The set breaks a requirement nothing can repair."""


class Site:
    """One deployment while a plan is made."""

    def __init__(self, state: State, deployment_id: str, fixed: Upgrades | None = None,
                 taken: set | None = None):
        deployment = state.deployments[deployment_id]
        self.state = state
        self.deployment_id = deployment_id
        self.running: dict[Package, rules.Version] = {
            p: versions.key(p[0], text) for p, text in deployment.packages.items()}
        self.current: dict[Package, Release] = {
            p: state.release_of[(p, v)] for p, v in self.running.items()}
        self.fixed: Upgrades = fixed if fixed is not None else {}
        self.taken = taken if taken is not None else set()   # (package, version) with a slot
        self.listed_by: dict[Package, list[Package]] = {}
        for p, release in sorted(self.current.items()):
            for requirement in release.requires:
                self.listed_by[requirement.package] = \
                    self.listed_by.get(requirement.package, ()) + (p,)
        self._options: dict[Package, list[Release]] = {}
        self._repairs: dict[tuple, tuple[Release, ...]] = {}
        self._opens: dict[tuple[Package, tuple], int] = {}

    # ---- what may be added -------------------------------------------------------------

    def options(self, package: Package) -> list[Release]:
        """The releases an upgrade of `package` may move to: newer than the one running,
        not yanked (rule 3), oldest first."""
        found = self._options.get(package)
        if found is None:
            found = self._options[package] = self.state.targets_newer(
                package, self.running[package])
        return found

    def kind(self, package: Package, release: Release) -> tuple:
        """All the search can tell apart about an upgrade: where its version lies among the
        ends of every range any release requires of the package (so which requirements on
        it hold), what its release requires, and its slot cost."""
        return (bisect.bisect_right(self.state.bounds.get(package, ()), release.version),
                release.requires, self.cost(package, release))

    def distinct(self, package: Package, releases, most: int | None = None) -> list[Release]:
        """The first release of each kind, in the order given (the first `most` of them): a
        set with any release of a kind is a set with the first one, at the same cost."""
        kinds, found = set(), []
        for release in releases:
            kind = self.kind(package, release)
            if kind not in kinds:
                kinds.add(kind)
                found.append(release)
                if len(found) == most:
                    break
        return found

    def opens(self, package: Package, release: Release) -> int:
        """How many advisories of the package contain the release's version."""
        key = (package, release.version)
        found = self._opens.get(key)
        if found is None:
            state = self.state
            found = self._opens[key] = sum(
                1 for a in state.advisories_of.get(package, ())
                if state.advisories[a].contains(release.version))
        return found

    def cost(self, package: Package, release: Release) -> int:
        """The slots one more upgrade takes beyond the plan (D-37, D-67)."""
        return int(package[0] == versions.PLAIN or (package, release.version) not in self.taken)

    # ---- rule 3 ------------------------------------------------------------------------

    def holds(self, upgrades: Upgrades) -> bool:
        """Whether rule 3's requirement sentences hold for fixed + `upgrades` together."""
        try:
            return not self.broken(upgrades)
        except Dead:
            return False

    def broken(self, upgrades: Upgrades) -> dict[Package, tuple[Release, ...]]:
        """The packages not upgraded that fixed + `upgrades` needs upgraded, each with the
        versions that would repair every requirement it breaks; raises `Dead` when one
        cannot be repaired."""
        both = {**self.fixed, **upgrades} if self.fixed else upgrades
        needs: dict[Package, tuple[Release, ...]] = {}
        for package, release in both.items():
            for requirement in release.requires:            # requirements of the upgrade
                other = requirement.package
                if other not in self.running:
                    raise Dead
                moved = both.get(other)
                if requirement.holds(moved.version if moved else self.running[other]):
                    continue
                if moved is not None:
                    raise Dead
                self._narrow(needs, other, self._meeting(other, requirement))
            for lister in self.listed_by.get(package, ()):                            # requirements on the upgrade
                if lister in both:
                    continue                 # checked with the lister's own new release
                if _requirement(self.current[lister], package).holds(release.version):
                    continue
                self._narrow(needs, lister, self._allowing(lister, package, release.version))
        return needs


    def _meeting(self, package: Package, requirement) -> tuple[Release, ...]:
        """The options of `package` inside the requirement's range."""
        key = (package, requirement)
        found = self._repairs.get(key)
        if found is None:
            found = self._repairs[key] = tuple(r for r in self.options(package)
                                               if requirement.holds(r.version))
        return found

    def _allowing(self, lister: Package, package: Package, version) -> tuple[Release, ...]:
        """The options of `lister` whose release does not require `package` outside
        `version`."""
        key = (lister, package, version)
        found = self._repairs.get(key)
        if found is None:
            found = self._repairs[key] = tuple(r for r in self.options(lister)
                                               if _allows(r, package, version))
        return found

    @staticmethod
    def _narrow(needs: dict, package: Package, repairs: tuple[Release, ...]) -> None:
        held = needs.get(package)
        if held is not None:
            repairs = tuple(r for r in held if r in repairs)
        if not repairs:
            raise Dead
        needs[package] = repairs

    # ---- the search --------------------------------------------------------------------

    def find(self, package: Package, starts: list[Release], budget: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
             effort: int | None = IMPROVE, look: int | None = None) -> Found | None:
        """A set of new upgrades that moves `package` to one of `starts` and that rule 3
        allows added to the plan within `budget` slots, or None when there is none. With
        `look` None that answer is exact; otherwise the search gives up (None) after `look`
        steps. The first set found (starts in the order given, repairs cheapest first) is
        then made cheaper while one is found within `effort` more search steps; with
        `effort` None, the result is a cheapest set."""
        if package in self.fixed or package not in self.running:
            return None
        starts = self.distinct(package, starts)
        best, limit = None, budget
        while True:
            search = _Search(self, limit, look if best is None else effort)
            if not any(search.run({package: r}, self.cost(package, r)) for r in starts):
                return best          # none at all, none cheaper, or out of effort
            best, limit = search.best, search.best.cost - 1
            if effort is not None:
                effort -= search.steps


@dataclass
class _Search:
    """One depth-first pass that takes the first set costing at most `limit`; with `effort`
    set, it stops looking (finding nothing) after that many steps."""
    site: Site
    limit: int
    effort: int | None = None
    best: Found | None = None
    steps: int = 0

    def __post_init__(self):
        self.seen: set[frozenset] = set()

    def run(self, upgrades: Upgrades, cost: int) -> bool:
        """Whether a set was found from `upgrades`, which cost `cost` slots."""
        if cost > self.limit:
            return False
        if self.effort is not None and self.steps >= self.effort:
            return False
        self.steps += 1
        mark = frozenset((p, r.version) for p, r in upgrades.items())
        if mark in self.seen:
            return False
        self.seen.add(mark)
        try:
            needs = self.site.broken(upgrades)
        except Dead:
            return False
        if not needs:
            self.best = Found(cost, tuple(upgrades.items()))
            return True
        floor = cost + sum(min(self.site.cost(p, r) for r in found)
                           for p, found in needs.items())
        if floor > self.limit:
            return False
        package, found = min(needs.items(), key=lambda item: (len(item[1]), item[0]))
        for release in _repairs(self.site, package, found):
            upgrades[package] = release
            done = self.run(upgrades, cost + self.site.cost(package, release))
            del upgrades[package]
            if done:
                return True
        return False


def _repairs(site: Site, package: Package, found: list[Release]) -> list[Release]:
    """The repairs of one package in the order tried, one of each kind: free ones first,
    then those inside the fewest advisories, newest first."""
    return site.distinct(package, sorted(
        reversed(found), key=lambda r: (site.cost(package, r), site.opens(package, r))))


def _requirement(release: Release, package: Package):
    return next(q for q in release.requires if q.package == package)


def _allows(release: Release, package: Package, version: rules.Version) -> bool:
    """Whether `release` either does not require `package` or allows it at `version`."""
    return all(q.holds(version) for q in release.requires if q.package == package)
