"""Unit tests of late scans and reading what was known (spec stage 4, "Late scans", "Reading
what was known", "Exposures over time"; D-81..D-89)."""
from __future__ import annotations

import unittest

from .base import Harness


class LateScanTest(Harness):
    def setUp(self):
        super().setUp()
        for n in range(5):
            self.release("libz", f"1.{n}.0")
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], day=1)
        self.scan("d1", [("libz", "1.0.0")], day=2)
        self.call("POST", "/deployments/d3/changes", "ops", {"criticality": 2, "day": 20})

    def rows(self, query=""):
        return [(r["deployment_id"], r["opened_day"], r["version"])
                for r in self.exposures("ops", query)[1]["exposures"]]

    def record(self, query=""):
        return self.call("GET", f"/deployments/d1{query}", "ops")[1]["deployment"]

    def test_the_fourteen_day_bound(self):
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan",
                                   {"day": 5, "packages": []}), (409, "stale_time"))
        self.assertEqual(self.scan("d1", [("libz", "1.0.0")], day=6)[0], 200)
        self.assertEqual(self.service.state.highest_day, 20)       # a late scan never raises it
        for path, body in (("/advisories/A1/exploited", {"day": 19}),
                           ("/deployments/d1/changes", {"criticality": 1, "day": 19})):
            self.assertEqual(self.code("POST", path, "feed" if "adv" in path else "ops", body),
                             (409, "stale_time"))

    def test_a_late_scan_rewrites_the_days_it_covers(self):
        self.scan("d1", [("libz", "1.2.0")], day=10)       # closed on day 10
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.rows("?as_of=9"), [("d1", 2, "1.0.0")])
        self.assertEqual(self.rows("?as_of=10"), [])
        # the record is the latest scan's (D-85, D-86)
        self.assertEqual(self.record()["last_scan_day"], 10)
        status, body = self.scan("d1", [("libz", "1.1.0")], day=8)     # superseded on day 10
        self.assertEqual(status, 200)
        self.assertEqual(body["deployment"]["last_scan_day"], 10)
        self.assertEqual(body["deployment"]["packages"][0]["version"], "1.2.0")
        self.assertEqual(self.rows("?as_of=8"), [("d1", 2, "1.1.0")])
        self.assertEqual(self.record("?as_of=9")["packages"][0]["version"], "1.1.0")
        self.assertEqual(self.record("?as_of=9")["last_scan_day"], 8)
        self.assertEqual(self.rows(), [])

    def test_instances_split_and_join(self):
        self.scan("d1", [("libz", "1.3.0")], day=7)        # splits: 2..6 and from 7 nothing
        self.assertEqual(self.rows(), [])
        self.scan("d1", [("libz", "1.1.0")], day=9)
        self.assertEqual(self.rows(), [("d1", 9, "1.1.0")])
        self.scan("d1", [("libz", "1.0.0")], day=7)        # same day, later: holds again
        self.assertEqual(self.rows(), [("d1", 7, "1.1.0")])  # from that moment on
        self.assertEqual(self.rows("?as_of=7"), [("d1", 7, "1.0.0")])
        self.assertEqual(self.rows("?as_of=6"), [("d1", 2, "1.0.0")])
        self.scan("d1", [("libz", "1.1.0")], day=8)        # still inside: nothing changes
        self.assertEqual(self.rows(), [("d1", 7, "1.1.0")])
        self.assertEqual(self.record("?as_of=7")["packages"][0]["version"], "1.0.0")

    def test_a_late_scan_opens_an_earlier_exposure(self):
        self.scan("d2", [("libz", "1.1.0")], day=6)
        self.assertEqual(self.rows(), [("d1", 2, "1.0.0"), ("d2", 6, "1.1.0")])
        self.scan("d2", [("libz", "1.1.0")], day=20)
        self.scan("d2", [("libz", "1.0.0")], day=7)
        self.assertEqual(self.rows("?deployment_id=d2"), [("d2", 6, "1.1.0")])
        self.assertEqual(self.rows("?as_of=7&deployment_id=d2"), [("d2", 6, "1.0.0")])

    def test_known_validation(self):
        for query in ("?known=5", "?as_of=5&known=4", "?as_of=5&known=21", "?as_of=5&known=x",
                      "?as_of=5&known=", "?as_of=5&known=-1", "?as_of=5&known=%2B6"):
            self.assertEqual(self.code("GET", "/exposures" + query, "ops"),
                             (422, "validation_failed"), query)
            self.assertEqual(self.code("GET", "/summary" + query, "ops"),
                             (422, "validation_failed"), query)
        self.assertEqual(self.code("GET", "/exposures?as_of=x&known=5", "ops")[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=5&known=20", "ops")[0], 200)
        self.assertEqual(self.call("GET", "/deployments/d1?known=2", "ops")[0], 200)

    def test_known_leaves_out_what_came_after(self):
        before = self.call("GET", "/summary?as_of=9", "ops")[1]
        self.call("POST", "/deployments/d1/changes", "ops", {"criticality": 5, "day": 21})
        self.scan("d1", [("libz", "1.3.0")], day=8)        # accepted after day 20 ended
        self.assertEqual(self.rows("?as_of=9"), [])
        self.assertEqual(self.rows("?as_of=9&known=20"), [("d1", 2, "1.0.0")])
        self.assertEqual(self.call("GET", "/summary?as_of=9&known=20", "ops")[1], before)
        self.assertEqual(self.rows("?as_of=9&known=21"), [])
        self.assertEqual(self.rows("?as_of=7&known=20"), self.rows("?as_of=7"))
        # known = the highest day answers as without it
        self.assertEqual(self.rows("?as_of=21&known=21"), self.rows())

    def test_late_scans_survive_a_restart(self):
        self.scan("d1", [("libz", "1.3.0")], day=7)
        self.service.log.close()
        self.service = type(self.service)(self.folder.name)
        self.assertEqual(self.rows("?as_of=6"), [("d1", 2, "1.0.0")])
        self.assertEqual(self.rows(), [])


if __name__ == "__main__":
    unittest.main()
