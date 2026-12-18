"""Unit tests of what plans and later scans say about upgrades carried out (D-93)."""
from __future__ import annotations

import unittest

from app import planner

from .base import Harness


class EvidenceTest(Harness):
    def setUp(self):
        super().setUp()
        for n in range(4):
            self.release("libz", f"1.{n}.0")
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], day=0)
        for deployment_id in ("d1", "d2", "d3"):
            self.call("POST", f"/deployments/{deployment_id}/changes", "ops",
                      {"windows": [0, 1, 2, 3, 4, 5, 6], "day": 0})
            self.scan(deployment_id, [("libz", "1.0.0")], day=0)
        plan = self.call("POST", "/plans", "ops", {"day": 0, "slots": 3})[1]["plan"]
        self.planned = {u["deployment_id"]: u["version"] for u in plan["upgrades"]}

    def evidence(self, day):
        return planner.Evidence(self.service.state, day)

    def test_pending_until_a_scan_says(self):
        found = self.evidence(1)
        self.assertEqual(found.pending, {(d, ("plain", "libz")) for d in ("d1", "d2", "d3")})
        self.assertEqual(found.blocked, {"t1"})      # d1 and d3: two upgrades, none done
        self.scan("d1", [("libz", self.planned["d1"])], day=1)          # done
        self.scan("d3", [("libz", "1.0.0")], day=1)          # failed
        found = self.evidence(2)
        self.assertEqual(found.pending, {("d2", ("plain", "libz"))})
        self.assertEqual(found.blocked, set())
        self.assertEqual(found.trust("d2", ("plain", "libz")), planner.PENDING)
        self.assertEqual(found.trust("d3", ("plain", "libz")), 1.0)

    def test_old_evidence_is_forgotten(self):
        found = self.evidence(planner.BLOCK_DAYS + 1)
        self.assertEqual(found.blocked, set())
        self.assertEqual(self.evidence(planner.LOOKBACK + 1).pending, set())


if __name__ == "__main__":
    unittest.main()
