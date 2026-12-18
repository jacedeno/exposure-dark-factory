"""Unit tests of rules 3 and 4 with requirements (spec stage 3, "Plans"; D-64..D-69).

The search in `bundles` and every plan are compared against brute force: every combination of
upgrades of a small deployment, checked with a model of rule 3 written here from D-64.
"""
from __future__ import annotations

import itertools
import random
import unittest

from app import bundles, versions

from .base import Harness

VERSIONS = ("1.0.0", "1.1.0", "1.2.0", "1.3.0")
NAMES = ("a", "b", "c", "d")
WINDOWS = [0, 1, 2, 3, 4, 5, 6]


# ---- the model: rule 3, slots and rule 4 from the decisions, by brute force ---------------

def running(state, deployment_id):
    return {p: state.release_of[(p, versions.key(p[0], text))]
            for p, text in state.deployments[deployment_id].packages.items()}


def allowed(state, package, release):
    """Releases newer than `release`, not yanked."""
    return [state.release_of[(package, v)] for v in state.releases[package]
            if v > release.version and not state.release_of[(package, v)].yanked]


def rule_3(state, deployment_id, upgrades) -> bool:
    """D-64's requirement sentences for one deployment's upgrades `upgrades` taken together."""
    now = running(state, deployment_id)
    after = {**now, **upgrades}
    for package, release in upgrades.items():
        for requirement in release.requires:
            if requirement.package not in after or \
                    not requirement.holds(after[requirement.package].version):
                return False
        for other, its in after.items():
            for requirement in its.requires:
                if requirement.package == package and not requirement.holds(release.version):
                    return False
    return True


def slots_of(plan) -> int:
    """D-37: plain upgrades one each, other ecosystems one per (package, version)."""
    plain = sum(1 for _, p, _ in plan if p[0] == versions.PLAIN)
    return plain + len({(p, r.version) for _, p, r in plan if p[0] != versions.PLAIN})


def sets_of(state, deployment_id, fixed):
    """Every non-empty set of new upgrades of the deployment (packages without one)."""
    now = running(state, deployment_id)
    free = [p for p in sorted(now) if p not in fixed]
    choices = [[None] + allowed(state, p, now[p]) for p in free]
    for picked in itertools.product(*choices):
        found = {p: r for p, r in zip(free, picked) if r is not None}
        if found:
            yield found


def closes(state, deployment_id, upgrades) -> bool:
    return any(e.package in upgrades and
               state.advisories[e.advisory_id].contains(upgrades[e.package].version)
               is False for e in state.exposures[deployment_id].values())


def rule_4_breaker(state, day, slots, plan):
    """A (deployment, set) that rule 4 says the plan should have used, or None."""
    if slots_of(plan) >= slots:
        return None
    for deployment_id in sorted(state.deployments):
        if not state.deployments[deployment_id].in_window(day) or \
                state.frozen(deployment_id, day):
            continue
        fixed = {p: r for d, p, r in plan if d == deployment_id}
        for extra in sets_of(state, deployment_id, fixed):
            if closes(state, deployment_id, extra) and \
                    rule_3(state, deployment_id, {**fixed, **extra}) and \
                    slots_of(plan + [(deployment_id, p, r) for p, r in extra.items()]) <= slots:
                return deployment_id, extra
    return None


# ---- random small fleets ------------------------------------------------------------------

class Fleet(Harness):
    def build(self, rng: random.Random, ecosystem: str, deployments=("d1", "d2", "d3")):
        """Releases with random requirements and yanks, scans, advisories; every deployment
        in a window every day."""
        def bound():
            return rng.choice((None,) + VERSIONS)

        for name in NAMES:
            for version in VERSIONS:
                requires = []
                for other in rng.sample([n for n in NAMES + ("x",) if n != name],
                                        rng.choice((0, 1, 1, 2))):
                    low, high = bound(), bound()
                    if low is not None and high is not None and low >= high:
                        low = None
                    requires.append({"package": other,
                                     "range": {"introduced": low, "fixed": high}})
                self.assertEqual(self.call("POST", "/releases", "feed", {
                    "ecosystem": ecosystem, "package": name, "version": version, "day": 0,
                    "requires": requires})[0], 201)
                if version != "1.0.0" and rng.random() < 0.1:
                    self.call("POST", "/yanks", "feed", {"ecosystem": ecosystem,
                                                         "package": name, "version": version,
                                                         "day": 0})
        for number, name in enumerate(NAMES):
            fixed = rng.choice(VERSIONS[1:])
            self.call("POST", "/advisories", "feed", {
                "advisory_id": f"A{number}", "ecosystem": ecosystem, "package": name,
                "ranges": [{"introduced": None, "fixed": fixed}], "severity": 50 + number,
                "likelihood": 1, "day": 0})
        for deployment_id in deployments:
            self.call("POST", f"/deployments/{deployment_id}/changes", "ops",
                      {"windows": WINDOWS, "day": 0})
            self.scan(deployment_id, [(ecosystem, name, rng.choice(VERSIONS[:2]))
                                      for name in rng.sample(NAMES, rng.randint(1, 4))])


class SearchTest(Fleet):
    def test_cheapest_against_brute_force(self):
        rng = random.Random(3)
        checked = found = 0
        for trial in range(150):
            self.tearDown()
            self.setUp()
            ecosystem = ("plain", "wren")[trial % 2]
            self.build(rng, ecosystem, deployments=("d1",))
            state = self.service.state
            now = running(state, "d1")
            fixed = {}
            for package in sorted(now):
                options = allowed(state, package, now[package])
                if options and rng.random() < 0.3:
                    fixed[package] = rng.choice(options)
            taken = {(p, r.version) for p in now for r in allowed(state, p, now[p])
                     if rng.random() < 0.3}
            site = bundles.Site(state, "d1", dict(fixed), taken)
            every = list(sets_of(state, "d1", fixed))
            for package in sorted(now):
                if package in fixed:
                    continue
                options = allowed(state, package, now[package])
                for starts in [[r] for r in options] + [options[::-1]] * bool(options):
                    for budget in range(0, 4):
                        best = None
                        for extra in every:
                            if any(extra.get(package) is r for r in starts) and \
                                    rule_3(state, "d1", {**fixed, **extra}):
                                cost = sum(int(ecosystem == "plain" or
                                               (p, r.version) not in taken)
                                           for p, r in extra.items())
                                best = cost if best is None else min(best, cost)
                        if best is not None and best > budget:
                            best = None
                        result = site.find(package, starts, budget, effort=None)
                        self.assertEqual(None if result is None else result.cost, best,
                                         (trial, package, [r.text for r in starts], budget))
                        some = site.find(package, starts, budget, effort=0)
                        self.assertEqual(some is None, best is None)
                        if some is not None:
                            self.assertLessEqual(some.cost, budget)
                            self.assertTrue(rule_3(state, "d1", {**fixed, **dict(some.upgrades)}))
                        if result is not None:
                            upgrades = dict(result.upgrades)
                            self.assertTrue(any(upgrades[package] is r for r in starts))
                            self.assertTrue(rule_3(state, "d1", {**fixed, **upgrades}))
                            found += 1
                        checked += 1
        self.assertGreater(found, 100)
        self.assertGreater(checked, found)


class PlanTest(Fleet):
    def plan(self, day, slots):
        status, body = self.call("POST", "/plans", "ops", {"day": day, "slots": slots})
        self.assertEqual(status, 201)
        state = self.service.state
        return [(u["deployment_id"], (u["ecosystem"], u["package"]),
                 state.release_of[((u["ecosystem"], u["package"]),
                                   versions.key(u["ecosystem"], u["version"]))])
                for u in body["plan"]["upgrades"]]

    def check(self, day, slots, plan):
        state = self.service.state
        self.assertLessEqual(slots_of(plan), slots)
        seen = set()
        for deployment_id, package, release in plan:
            self.assertNotIn((deployment_id, package), seen)
            seen.add((deployment_id, package))
            self.assertIn(release, allowed(state, package,
                                           running(state, deployment_id)[package]))
        for deployment_id in {d for d, _, _ in plan}:
            self.assertTrue(rule_3(state, deployment_id,
                                   {p: r for d, p, r in plan if d == deployment_id}))
        self.assertIsNone(rule_4_breaker(state, day, slots, plan), (day, slots))

    def test_plans_keep_rules_3_and_4(self):
        rng = random.Random(11)
        upgrades = 0
        for trial in range(200):
            self.tearDown()
            self.setUp()
            self.build(rng, ("plain", "wren", "heron")[trial % 3])
            for day in range(3):
                slots = rng.randint(0, 4)
                plan = self.plan(day, slots)
                upgrades += len(plan)
                self.check(day, slots, plan)
        self.assertGreater(upgrades, 100)

    def test_the_specification_example(self):
        for ecosystem in ("plain", "wren"):
            self.tearDown()
            self.setUp()
            self.example(ecosystem)

    def example(self, ecosystem):
        def release(package, version, requires=()):
            self.assertEqual(self.call("POST", "/releases", "feed", {
                "ecosystem": ecosystem, "package": package, "version": version, "day": 0,
                "requires": [{"package": p, "range": {"introduced": low, "fixed": high}}
                             for p, low, high in requires]})[0], 201)

        release("libz", "1.0.0")
        release("libz", "1.1.0")
        release("libz", "2.0.0")
        release("api", "1.0.0", [("libz", None, "1.1.0")])
        release("worker", "1.0.0", [("libz", None, "1.1.0")])
        release("api", "2.0.0", [("libz", "1.1.0", None)])
        release("worker", "2.0.0", [("libz", "1.1.0", "2.0.0")])
        self.call("POST", "/advisories", "feed", {
            "advisory_id": "A1", "ecosystem": ecosystem, "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 75,
            "likelihood": 1, "day": 0})
        self.scan("d1", [(ecosystem, p, "1.0.0") for p in ("libz", "api", "worker")])
        # d1 has windows on days 0 and 3
        two = self.plan(0, 2)
        self.assertEqual(two, [])
        three = self.plan(3, 3)
        self.assertEqual(sorted((p[1], r.text) for _, p, r in three),
                         [("api", "2.0.0"), ("libz", "1.1.0"), ("worker", "2.0.0")])
        self.check(3, 3, three)


if __name__ == "__main__":
    unittest.main()
