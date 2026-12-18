"""Unit tests of amendments, withdrawals and late exploit flags (spec stage 4, "Amendments and
withdrawals", "Exploits found late"; D-75..D-80, D-83)."""
from __future__ import annotations

import unittest

from .base import Harness

RANGE = [{"introduced": "1.0.0", "fixed": "1.3.0"}]


class RevisionTest(Harness):
    def setUp(self):
        super().setUp()
        for n in range(6):
            self.release("libz", f"1.{n}.0")
            self.release("libz", f"1.{n}.0", ecosystem="wren")
        self.advisory("A1", "libz", RANGE, severity=75, day=1)
        self.scan("d1", [("libz", "1.1.0")], day=2)
        self.scan("d2", [("libz", "1.4.0")], day=2)

    def amend(self, body, advisory_id="A1", token="feed", key=None):
        return self.call("POST", f"/advisories/{advisory_id}/amendments", token, body, key)

    def withdraw(self, day, advisory_id="A1", token="feed", key=None):
        return self.call("POST", f"/advisories/{advisory_id}/withdrawal", token, {"day": day},
                         key)

    def rows(self, query=""):
        return [(r["deployment_id"], r["advisory_id"], r["opened_day"], r["fix_by"])
                for r in self.exposures("ops", query)[1]["exposures"]]

    def test_record_keys(self):
        record = self.call("GET", "/advisories/A1", "ops")[1]["advisory"]
        self.assertEqual(list(record), ["advisory_id", "ecosystem", "package", "ranges",
                                        "severity", "likelihood", "published_day",
                                        "exploited_day", "amended_day", "withdrawn_day"])
        self.assertEqual((record["amended_day"], record["withdrawn_day"]), (None, None))

    def test_amendment_validation_and_order(self):
        self.assertEqual(self.code("POST", "/advisories/A1/amendments", None, {"day": 3}),
                         (401, "unauthenticated"))
        for token in ("ops", "scan", "team1"):
            self.assertEqual(self.amend({"day": 3, "severity": 1}, token=token)[0], 403)
        self.assertEqual(self.code("POST", "/advisories/NOPE/amendments", "feed", {"day": 3}),
                         (404, "not_found"))
        for body in ({"day": 3}, {"day": 3, "ranges": None}, {"day": 3, "severity": None},
                     {"day": 3, "severity": 101}, {"day": 3, "severity": 5.0},
                     {"day": 3, "ranges": []}, {"day": 3, "severity": 5, "likelihood": 1},
                     {"day": 3, "ranges": [{"introduced": "2.0.0", "fixed": "1.0.0"}]},
                     {"day": 3, "ranges": [{"introduced": "1.0", "fixed": None}] * 11},
                     {"severity": 5}, {"day": -1, "severity": 5}):
            self.assertEqual(self.code("POST", "/advisories/A1/amendments", "feed", body),
                             (422, "validation_failed"), body)
        # validation happens before the key; stale_time after it
        self.assertEqual(self.amend({"day": 1, "severity": 5}, key="")[0], 422)
        self.assertEqual(self.code("POST", "/advisories/A1/amendments", "feed",
                                   {"day": 1, "severity": 5}), (409, "stale_time"))

    def test_ranges_checked_in_the_advisory_ecosystem(self):
        self.advisory("W1", "libz", [{"introduced": "1.0.0", "fixed": None}], day=2,
                      ecosystem="wren")
        self.assertEqual(self.amend({"day": 3, "ranges": [{"introduced": None,
                                                           "fixed": "1.2.0"}]}, "W1")[0], 200)
        self.assertEqual(self.amend({"day": 3, "ranges": [{"introduced": None,
                                                           "fixed": "1.2.0-x.y?"}]}, "W1")[0],
                         422)

    def test_amendment_moves_exposures_at_its_moment(self):
        status, body = self.amend({"day": 5, "ranges": [{"introduced": "1.3.0",
                                                         "fixed": "1.5.0"}]})
        self.assertEqual(status, 200)
        self.assertEqual(body["advisory"]["ranges"], [{"introduced": "1.3.0", "fixed": "1.5.0"}])
        self.assertEqual(body["advisory"]["amended_day"], 5)
        self.assertEqual(self.rows(), [("d2", "A1", 5, 35)])
        self.assertEqual(self.rows("?as_of=4"), [("d1", "A1", 2, 32)])
        # an exposure still holding continues: same opened_day
        self.amend({"day": 6, "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}]})
        self.assertEqual(self.rows(), [("d1", "A1", 6, 36), ("d2", "A1", 5, 35)])

    def test_severity_amendment_moves_fix_by_on_the_day_read(self):
        self.amend({"day": 10, "severity": 95})
        self.assertEqual(self.rows(), [("d1", "A1", 2, 9)])
        self.assertEqual(self.rows("?as_of=9"), [("d1", "A1", 2, 32)])
        row = self.exposures()[1]["exposures"][0]
        self.assertTrue(row["overdue"])
        summary = self.call("GET", "/summary", "ops")[1]
        self.assertEqual((summary["overdue"], summary["risk"]), (1, 3 * 95 * 5))
        self.assertEqual(self.call("GET", "/summary?as_of=9", "ops")[1]["risk"], 3 * 75)
        self.assertEqual(self.call("GET", "/advisories/A1", "ops")[1]["advisory"]["likelihood"],
                         10)

    def test_withdrawal(self):
        status, body = self.withdraw(4)
        self.assertEqual((status, body["advisory"]["withdrawn_day"]), (200, 4))
        self.assertEqual(body["advisory"]["ranges"], RANGE)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.rows("?as_of=3"), [("d1", "A1", 2, 32)])
        self.scan("d3", [("libz", "1.0.0")], day=5)
        self.assertEqual(self.rows(), [])
        self.assertEqual(self.code("POST", "/advisories/A1/withdrawal", "feed", {"day": 5}),
                         (409, "withdrawn"))
        self.assertEqual(self.code("POST", "/advisories/A1/amendments", "feed",
                                   {"day": 5, "severity": 1}), (409, "withdrawn"))
        self.assertEqual(self.code("POST", "/advisories/A1/exploited", "feed", {"day": 5}),
                         (409, "withdrawn"))
        self.assertEqual(self.call("GET", "/advisories/A1", "ops")[0], 200)
        for body in ({}, {"day": 5, "x": 1}, {"day": "5"}):
            self.assertEqual(self.code("POST", "/advisories/A1/withdrawal", "feed", body),
                             (422, "validation_failed"))

    def test_repeats_and_withdrawn_order(self):
        """D-79: stale_time before withdrawn; a repeated key answers as before."""
        first = self.withdraw(4, key="w")
        self.assertEqual(self.withdraw(4, key="w"), first)
        self.assertEqual(self.code("POST", "/advisories/A1/exploited", "feed", {"day": 3}),
                         (409, "stale_time"))

    def test_since(self):
        for body in ({"day": 5, "since": 6}, {"day": 5, "since": -1}, {"day": 5, "since": None},
                     {"day": 5, "since": "2"}, {"day": 5, "since": 2.0}):
            self.assertEqual(self.code("POST", "/advisories/A1/exploited", "feed", body),
                             (422, "validation_failed"), body)
        self.assertEqual(self.code("POST", "/advisories/A1/exploited", "feed",
                                   {"day": 5, "since": 0}), (409, "before_publication"))
        status, body = self.call("POST", "/advisories/A1/exploited", "feed",
                                 {"day": 5, "since": 2})
        self.assertEqual((status, body["advisory"]["exploited_day"]), (200, 2))
        self.assertEqual(self.code("POST", "/advisories/A1/exploited", "feed",
                                   {"day": 5, "since": 0}), (409, "already_exploited"))
        self.assertTrue(self.exposures("ops", "?as_of=2")[1]["exposures"][0]["exploited"])
        self.assertFalse(self.exposures("ops", "?as_of=1")[1]["exposures"] or False)
        self.assertEqual(self.call("GET", "/summary?as_of=3", "ops")[1]["risk"], 3 * 75 * 10)
        # as known at the end of day 4, the flag had not been sent
        self.assertEqual(self.call("GET", "/summary?as_of=3&known=4", "ops")[1]["risk"],
                         3 * 75)
        self.assertFalse(self.exposures("ops", "?as_of=3&known=4")[1]["exposures"][0]
                         ["exploited"])

    def test_since_equal_to_publication(self):
        self.assertEqual(self.call("POST", "/advisories/A1/exploited", "feed",
                                   {"day": 3, "since": 1})[0], 200)


if __name__ == "__main__":
    unittest.main()
