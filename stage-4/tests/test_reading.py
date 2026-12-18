"""The day ledger's list of exposures (D-96): replacing some deployments' exposures in a kept
list gives the list made from scratch."""
from __future__ import annotations

import random
import unittest

from app.reading import Held
from app.timeline import Exposure


def rows_of(rng: random.Random, deployments: list[str]) -> dict[str, list[Exposure]]:
    found = {}
    for deployment_id in deployments:
        advisories = sorted(rng.sample(["A1", "A10", "A2", "B.1", "a:9", "z_0"], rng.randint(0, 4)))
        if advisories:
            found[deployment_id] = [Exposure(deployment_id, a, ("pypi", "p"), (1, n))
                                    for n, a in enumerate(advisories)]
    return found


class HeldTest(unittest.TestCase):
    def test_spliced_equals_made_from_scratch(self):
        rng = random.Random(7)
        deployments = ["d1", "d10", "d2", "d2-x", "e", "zz"]
        for _ in range(300):
            before = rows_of(rng, deployments)
            changed = set(rng.sample(deployments + ["new", "a0"], rng.randint(0, 5)))
            after = dict(before)
            for deployment_id, rows in rows_of(rng, sorted(changed)).items():
                after[deployment_id] = rows
            for deployment_id in sorted(changed):
                if rng.random() < 0.3:
                    after.pop(deployment_id, None)
            spliced = Held.of(before).spliced(after, changed)
            fresh = Held.of(after)
            self.assertEqual([id(e) for e in spliced.rows], [id(e) for e in fresh.rows])
            self.assertEqual(spliced.keys, fresh.keys)


if __name__ == "__main__":
    unittest.main()
