"""Unit tests of plans counted in slots (spec stage 2, "Plans"; D-37..D-39): rules 3 and 4 of
spec §1 checked by a model written from the rules, over seeded random fleets."""
from __future__ import annotations

import random
import unittest

from app import versions

from .base import Harness

VERSIONS = {"plain": ["1.0.0", "1.1.0", "1.2.0", "2.0.0"],
            "wren": ["1.0.0-rc.1", "1.0.0", "1.0.1+b2", "1.1.0"],
            "heron": ["1.0", "1.0.post1", "1.1rc1", "1.1.0"],
            "crane": ["1.0-1", "1.0+dfsg1-1", "1.1~rc1-1", "1.1-1"]}
SPELLINGS = {"1.0.0": "1.0.0+x", "1.0": "1.0.0", "1.0-1": "0:1.0-1"}


class SlotTest(Harness):
    def test_one_slot_per_package_and_version(self):
        self.release("libz", "1.0", ecosystem="heron")
        self.release("libz", "2.0", ecosystem="heron")
        self.release("liba", "1.0.0")
        self.release("liba", "2.0.0")
        for deployment_id in ("d1", "d3"):
            self.scan(deployment_id, [("heron", "libz", "1.0"), ("liba", "1.0.0")])
        self.advisory("H", "libz", [{"introduced": None, "fixed": "2.0"}], ecosystem="heron",
                      severity=90)
        self.advisory("P", "liba", [{"introduced": None, "fixed": "2.0.0"}], severity=50)
        upgrades = self.call("POST", "/plans", "ops", {"day": 0, "slots": 2})[1]["plan"][
            "upgrades"]
        # both heron upgrades share one slot; one plain upgrade takes the other
        self.assertEqual([(u["deployment_id"], u["ecosystem"]) for u in upgrades],
                         [("d1", "heron"), ("d1", "plain"), ("d3", "heron")])

    def test_rules_3_and_4_in_slots(self):
        for seed in range(60):
            with self.subTest(seed=seed):
                self.tearDown()
                self.setUp()
                self.random_fleet(random.Random(seed))

    def random_fleet(self, rng: random.Random) -> None:  # pylint: disable=too-many-locals
        packages = [(e, n) for e in VERSIONS for n in ("liba", "libz")]
        released = {}
        for ecosystem, name in packages:
            released[(ecosystem, name)] = [v for v in VERSIONS[ecosystem] if rng.random() < .8]
            for version in released[(ecosystem, name)]:
                self.release(name, version, ecosystem=ecosystem)
        yanked = set()
        for (ecosystem, name), texts in released.items():
            for version in texts:
                if rng.random() < .15:
                    self.call("POST", "/yanks", "feed", {"ecosystem": ecosystem, "package": name,
                                                        "version": version, "day": 0})
                    yanked.add((ecosystem, name, versions.key(ecosystem, version)))
        for deployment_id in ("d1", "d2", "d3"):
            runs = [(e, n, SPELLINGS.get(v, v) if rng.random() < .3 else v)
                    for (e, n), texts in released.items() if texts and rng.random() < .6
                    for v in [rng.choice(texts)]]
            self.scan(deployment_id, runs)
        for i in range(rng.randint(1, 8)):
            ecosystem, name = rng.choice(packages)
            texts = VERSIONS[ecosystem]
            low = rng.randrange(len(texts))
            fixed = rng.choice([None] + texts[low + 1:])
            self.advisory(f"A{i}", name, [{"introduced": rng.choice([None, texts[low]]),
                                           "fixed": fixed}], severity=rng.randint(0, 100),
                          ecosystem=ecosystem)
        if rng.random() < .5:
            self.call("POST", "/freezes", "ops", {"deployment_id": "d3", "from": 0, "until": 0,
                                                  "day": 0})
        slots = rng.randint(0, 5)
        status, body = self.call("POST", "/plans", "ops", {"day": 0, "slots": slots})
        self.assertEqual(status, 201)
        self.check(body["plan"]["upgrades"], slots, yanked)

    def check(self, upgrades: list, slots: int, yanked: set) -> None:
        """Rules 3 and 4 of spec §1 as stage 2 counts them, from the service's own records."""
        state = self.service.state
        fleet = {d: self.call("GET", f"/deployments/{d}", "ops")[1]["deployment"]
                 for d in ("d1", "d2", "d3")}
        exposures = self.call("GET", "/exposures?limit=500", "ops")[1]["exposures"]
        windowed = {d for d, r in fleet.items() if 0 in r["windows"] and d != "d3"
                    or d == "d3" and 0 in r["windows"] and not state.frozen("d3", 0)}

        def runs(deployment_id, ecosystem, name):
            return next((p["version"] for p in fleet[deployment_id]["packages"]
                         if (p["ecosystem"], p["package"]) == (ecosystem, name)), None)

        def allowed(deployment_id, ecosystem, name, version):
            running = runs(deployment_id, ecosystem, name)
            at = versions.key(ecosystem, version)
            return (deployment_id in windowed and running is not None
                    and state.release((ecosystem, name), at) is not None
                    and (ecosystem, name, at) not in yanked
                    and at > versions.key(ecosystem, running))

        def closes(deployment_id, ecosystem, name, version):
            at = versions.key(ecosystem, version)
            return any(e["deployment_id"] == deployment_id and
                       (e["ecosystem"], e["package"]) == (ecosystem, name) and
                       not state.advisories[e["advisory_id"]].contains(at) for e in exposures)

        taken = set()
        for u in upgrades:
            self.assertTrue(allowed(u["deployment_id"], u["ecosystem"], u["package"],
                                    u["version"]), u)
            taken.add((u["deployment_id"], u["ecosystem"], u["package"])
                      if u["ecosystem"] == "plain" else
                      (u["ecosystem"], u["package"], versions.key(u["ecosystem"], u["version"])))
        planned = {(u["deployment_id"], u["ecosystem"], u["package"]) for u in upgrades}
        self.assertEqual(len(planned), len(upgrades))           # one per deployment, package
        self.assertLessEqual(len(taken), slots)
        if len(taken) < slots:                                    # rule 4
            for deployment_id, record in fleet.items():
                for p in record["packages"]:
                    if (deployment_id, p["ecosystem"], p["package"]) in planned:
                        continue
                    for text in VERSIONS[p["ecosystem"]]:
                        self.assertFalse(
                            allowed(deployment_id, p["ecosystem"], p["package"], text) and
                            closes(deployment_id, p["ecosystem"], p["package"], text),
                            (deployment_id, p, text))


if __name__ == "__main__":
    unittest.main()
