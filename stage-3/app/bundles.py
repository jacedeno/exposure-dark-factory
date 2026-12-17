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
Every valid superset of the start is therefore reached, and branch and bound on the slot cost
(D-67) finds the cheapest. Nothing is given up on: the search is exact.
"""
from __future__ import annotations

from dataclasses import dataclass

from . import rules, versions
from .state import Package, Release, State

Upgrades = dict[Package, Release]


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
                self.listed_by.setdefault(requirement.package, []).append(p)
        self._options: dict[Package, list[Release]] = {}

    # ---- what may be added -------------------------------------------------------------

    def options(self, package: Package) -> list[Release]:
        """The releases an upgrade of `package` may move to: newer than the one running,
        not yanked (rule 3), oldest first."""
        found = self._options.get(package)
        if found is None:
            found = self._options[package] = self.state.targets_newer(
                package, self.running[package])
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

    def broken(self, upgrades: Upgrades) -> dict[Package, list[Release]]:
        """The packages not upgraded that fixed + `upgrades` needs upgraded, each with the
        versions that would repair every requirement it breaks; raises `Dead` when one
        cannot be repaired."""
        both = {**self.fixed, **upgrades}
        needs: dict[Package, list[Release]] = {}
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
                self._narrow(needs, other, lambda r, q=requirement: q.holds(r.version))
            for lister in self.listed_by.get(package, ()):    # requirements on the upgrade
                if lister in both:
                    continue                 # checked with the lister's own new release
                requirement = _requirement(self.current[lister], package)
                if requirement.holds(release.version):
                    continue
                self._narrow(needs, lister,
                             lambda r, p=package, v=release.version: _allows(r, p, v))
        return needs

    def _narrow(self, needs: dict, package: Package, keep) -> None:
        found = [r for r in needs.get(package, self.options(package)) if keep(r)]
        if not found:
            raise Dead
        needs[package] = found

    # ---- the search --------------------------------------------------------------------

    def cheapest(self, start: Upgrades, budget: int) -> Found | None:
        """The set of new upgrades containing `start` that rule 3 allows added to the plan
        with the fewest slots, if one takes at most `budget`; on equal cost, the first found
        (repairs tried cheapest first, then newest version first)."""
        if any(p in self.fixed or p not in self.running for p in start):
            return None
        search = _Search(self, budget)
        search.run(dict(start), sum(self.cost(p, r) for p, r in start.items()))
        return search.best


@dataclass
class _Search:
    site: Site
    budget: int
    best: Found | None = None

    def __post_init__(self):
        self.seen: set[frozenset] = set()

    def run(self, upgrades: Upgrades, cost: int) -> None:
        limit = self.budget if self.best is None else self.best.cost - 1
        if cost > limit:
            return
        mark = frozenset((p, r.version) for p, r in upgrades.items())
        if mark in self.seen:
            return
        self.seen.add(mark)
        try:
            needs = self.site.broken(upgrades)
        except Dead:
            return
        if not needs:
            self.best = Found(cost, tuple(upgrades.items()))
            return
        floor = cost + sum(min(self.site.cost(p, r) for r in found)
                           for p, found in needs.items())
        if floor > limit:
            return
        package, found = min(needs.items(), key=lambda item: (len(item[1]), item[0]))
        for release in _repairs(self.site, package, found):
            upgrades[package] = release
            self.run(upgrades, cost + self.site.cost(package, release))
            del upgrades[package]
            if self.best is not None and self.best.cost <= cost:
                return               # nothing below this branch can be cheaper


def _repairs(site: Site, package: Package, found: list[Release]) -> list[Release]:
    """The repairs of one package in the order tried: free ones first, newest first."""
    return sorted(reversed(found), key=lambda r: site.cost(package, r))


def _requirement(release: Release, package: Package):
    return next(q for q in release.requires if q.package == package)


def _allows(release: Release, package: Package, version: rules.Version) -> bool:
    """Whether `release` either does not require `package` or allows it at `version`."""
    return all(q.holds(version) for q in release.requires if q.package == package)
