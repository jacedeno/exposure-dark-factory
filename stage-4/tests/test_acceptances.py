"""Unit tests of accepted risk (spec stage 4, "Accepted risk"; D-90..D-92)."""
from __future__ import annotations

import unittest

from app import planner

from .base import Harness


class AcceptanceTest(Harness):
    def setUp(self):
        super().setUp()
        for n in range(4):
            self.release("libz", f"1.{n}.0")
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=95,
                      day=1)
        self.scan("d1", [("libz", "1.0.0")], day=2)

    def accept(self, body, token="team1", key=None):
        return self.call("POST", "/acceptances", token, body, key)

    def test_validation_and_order(self):
        body = {"deployment_id": "d1", "advisory_id": "A1", "until": 9, "day": 3}
        self.assertEqual(self.code("POST", "/acceptances", None, body), (401, "unauthenticated"))
        for token in ("feed", "scan"):
            self.assertEqual(self.accept(body, token)[0], 403)
        for bad in ({**body, "until": 2}, {**body, "until": None}, {**body, "x": 1},
                    {**body, "deployment_id": "d 1"}, {**body, "advisory_id": 7},
                    {k: v for k, v in body.items() if k != "until"}):
            self.assertEqual(self.code("POST", "/acceptances", "team1", bad),
                             (422, "validation_failed"), bad)
        self.assertEqual(self.code("POST", "/acceptances", "team1", {**body, "day": 1}),
                         (409, "stale_time"))
        self.assertEqual(self.code("POST", "/acceptances", "team1",
                                   {**body, "deployment_id": "d9"}), (404, "not_found"))
        self.assertEqual(self.code("POST", "/acceptances", "team2", body), (404, "not_found"))
        self.assertEqual(self.code("POST", "/acceptances", "team1",
                                   {**body, "advisory_id": "A9"}), (409, "not_exposed"))
        self.assertEqual(self.code("POST", "/acceptances", "team1",
                                   {**body, "deployment_id": "d3"}), (409, "not_exposed"))
        status, answer = self.accept(body, key="once")
        self.assertEqual((status, answer), (201, {"acceptance": {
            "deployment_id": "d1", "advisory_id": "A1", "from": 3, "until": 9}}))
        self.assertEqual(self.accept(body, key="once"), (201, answer))
        self.assertEqual(self.accept(body, "ops")[0], 201)
        # a refusal is kept under its key
        refused = self.accept({**body, "advisory_id": "A9"}, key="no")
        self.scan("d1", [("libz", "1.0.0")], day=3)
        self.assertEqual(self.accept({**body, "advisory_id": "A9"}, key="no"), refused)

    def test_effect_on_records_and_summary(self):
        self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 12, "day": 5})
        self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 15, "day": 6})
        self.call("POST", "/deployments/d3/changes", "ops", {"criticality": 2, "day": 20})
        records = {day: self.exposures("ops", f"?as_of={day}")[1]["exposures"][0]
                   for day in (4, 5, 12, 15, 16)}
        self.assertEqual({d: r["accepted_until"] for d, r in records.items()},
                         {4: None, 5: 12, 12: 15, 15: 15, 16: None})
        self.assertEqual({d: r["overdue"] for d, r in records.items()},
                         {4: False, 5: False, 12: False, 15: False, 16: True})
        self.assertEqual(list(records[5])[-1], "accepted_until")
        summaries = {day: self.call("GET", f"/summary?as_of={day}", "ops")[1]
                     for day in (4, 10, 16)}
        self.assertEqual(summaries[4]["risk"], 3 * 95)
        self.assertEqual((summaries[10]["risk"], summaries[10]["overdue"],
                          summaries[10]["open_exposures"]), (0, 0, 1))
        self.assertEqual((summaries[16]["risk"], summaries[16]["overdue"]), (3 * 95 * 5, 1))

    def test_an_acceptance_covers_a_later_exposure_of_the_pair(self):
        self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 3})
        self.scan("d1", [("libz", "1.3.0")], day=4)
        self.scan("d1", [("libz", "1.1.0")], day=6)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["accepted_until"]), (6, 20))

    def test_rule_4_leaves_accepted_exposures(self):
        self.call("POST", "/deployments/d1/changes", "ops", {"windows": [0, 1, 2, 3, 4, 5, 6],
                                                             "day": 3})
        self.accept({"deployment_id": "d1", "advisory_id": "A1", "until": 40, "day": 3})
        plan = self.call("POST", "/plans", "ops", {"day": 3, "slots": 2})[1]["plan"]
        self.assertEqual(plan["upgrades"], [])     # nothing it must close; worth nothing now
        self.assertEqual(planner.horizon_weight(self.service.state.advisories["A1"], 3, 9, 3,
                                                10, 8), 3 * 95 * (1 + 5 * 3))


if __name__ == "__main__":
    unittest.main()
