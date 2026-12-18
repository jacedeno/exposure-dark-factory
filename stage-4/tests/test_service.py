"""Unit tests of the service without HTTP. Run from stage-4/: python3 -m unittest -v"""
from __future__ import annotations

import unittest

from app.service import Service

from .base import RESET, Harness, Headers


class ServiceTest(Harness):  # pylint: disable=too-many-public-methods
    # ---- §4, §5: check order, callers, tokens ---------------------------------------------

    def test_health_and_unknown_path(self):
        self.assertEqual(self.call("GET", "/health"), (200, {"status": "ok"}))
        self.assertEqual(self.code("GET", "/nothing", "ops"), (404, "not_found"))

    def test_check_order(self):
        self.assertEqual(self.code("POST", "/deployments/zz/scans", None, {}), (401,
                                                                               "unauthenticated"))
        self.assertEqual(self.code("POST", "/deployments/zz/scans", "feed", {}), (403,
                                                                                  "forbidden"))
        self.assertEqual(self.code("POST", "/deployments/zz/scans", "scan", {}), (404,
                                                                                  "not_found"))
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan", {}),
                         (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan",
                                   {"day": 0, "packages": []}, key=False),
                         (422, "validation_failed"))

    def test_caller_table(self):
        self.assertEqual(self.code("GET", "/summary", "team1"), (403, "forbidden"))
        self.assertEqual(self.code("GET", "/advisories/A1", "feed"), (403, "forbidden"))
        self.assertEqual(self.code("GET", "/deployments/d2", "team1"), (404, "not_found"))
        self.assertEqual(self.call("GET", "/deployments/d1", "team1")[0], 200)
        self.assertEqual(self.code("POST", "/plans", "team1", {"day": 0, "slots": 1}),
                         (403, "forbidden"))
        self.assertEqual(self.code("GET", "/exposures", "scan"), (403, "forbidden"))

    def test_tokens(self):
        self.assertEqual(self.call("POST", "/tokens", "ops",
                                   {"team_id": "t1", "token": "new1", "day": 2}),
                         (200, {"token": {"team_id": "t1", "day": 2}}))
        self.assertEqual(self.code("GET", "/deployments/d1", "team1"), (401, "unauthenticated"))
        self.assertEqual(self.call("GET", "/deployments/d1", "new1")[0], 200)
        self.assertEqual(self.code("POST", "/tokens", "ops",
                                   {"role": "feed", "token": "team1", "day": 2}),
                         (409, "token_taken"))
        self.assertEqual(self.code("POST", "/tokens", "ops",
                                   {"team_id": "t9", "token": "x", "day": 2}),
                         (404, "not_found"))
        for bad in ({"role": "ops", "token": "x", "day": 2},
                    {"role": "feed", "team_id": "t1", "token": "x", "day": 2},
                    {"token": "x", "day": 2}, {"role": "feed", "token": "", "day": 2}):
            self.assertEqual(self.code("POST", "/tokens", "ops", bad),
                             (422, "validation_failed"))
        self.assertEqual(self.call("POST", "/tokens", "ops",
                                   {"role": "scanner", "token": "s2", "day": 2}),
                         (200, {"token": {"role": "scanner", "day": 2}}))

    def test_reset_validation_changes_nothing(self):
        self.release("libz", "1.0.0")
        bad = dict(RESET, deployments=[dict(RESET["deployments"][0], team_id="t9")])
        self.assertEqual(self.code("POST", "/_test/reset", body=bad), (422, "validation_failed"))
        bad = dict(RESET, ops_token="feed")
        self.assertEqual(self.code("POST", "/_test/reset", body=bad), (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/releases", "feed",
                                   {"package": "libz", "version": "1.0.0", "day": 0}),
                         (409, "already_released"))

    # ---- §3, §6-§9: domain ----------------------------------------------------------------

    def test_versions_and_validation(self):
        for version in ("01.0.0", "1.0", "1.0.0.0", "1.0.0-rc", "1234567890.0.0", " 1.0.0"):
            self.assertEqual(self.code("POST", "/releases", "feed",
                                       {"package": "libz", "version": version, "day": 0}),
                             (422, "validation_failed"), version)
        self.assertEqual(self.code("POST", "/releases", "feed",
                                   {"package": "libz", "version": "1.0.0", "day": 0.0}),
                         (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/releases", "feed",
                                   {"package": "libz", "version": "1.0.0", "day": True}),
                         (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/releases", "feed",
                                   {"package": "libz", "version": "1.0.0", "day": 0, "x": 1}),
                         (422, "validation_failed"))
        self.assertEqual(self.advisory("A1", "libz", [{"introduced": "1.2.0",
                                                       "fixed": "1.2.0"}])[0], 422)
        self.assertEqual(self.advisory("A1", "libz", [{"introduced": "1.0.0"}])[0], 422)

    def test_exposures_open_close_and_versions(self):
        for version in ("1.0.0", "1.9.0", "1.10.0", "2.0.0"):
            self.release("libz", version)
        self.scan("d1", [("libz", "1.9.0")], day=1)
        status, body = self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.10.0"}],
                                     severity=90, day=2)
        self.assertEqual(status, 201)
        self.assertEqual(body["advisory"]["published_day"], 2)
        rows = self.exposures()[1]["exposures"]
        self.assertEqual(rows, [{"deployment_id": "d1", "advisory_id": "A1",
                                 "ecosystem": "plain", "package": "libz",
                                 "version": "1.9.0", "via": ["libz"], "opened_day": 2, "fix_by": 9,
                                 "exploited": False, "overdue": False,
                                 "accepted_until": None}])
        # moving inside the range keeps the exposure (D-6)
        self.scan("d1", [("libz", "1.0.0")], day=5)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"]), ("1.0.0", 2))
        self.call("POST", "/advisories/A1/exploited", "feed", {"day": 10})
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["exploited"], row["overdue"]), (True, True))
        self.assertEqual(self.call("GET", "/summary", "ops")[1],
                         {"day": 10, "open_exposures": 1, "overdue": 1, "exploited_open": 1,
                          "risk": 3 * 90 * 10 * 5})
        self.scan("d1", [("libz", "1.10.0")], day=11)
        self.assertEqual(self.exposures()[1]["exposures"], [])
        self.scan("d1", [("libz", "1.9.0")], day=12)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (12, 19))
        self.assertEqual(self.code("POST", "/advisories/A1/exploited", "feed", {"day": 12}),
                         (409, "already_exploited"))

    def test_scan_rules(self):
        self.release("libz", "1.0.0")
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan", {
            "day": 0, "packages": [{"package": "libz", "version": "1.0.0"},
                                   {"package": "libz", "version": "1.0.0"}]}),
                         (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan", {
            "day": 0, "packages": [{"package": "liba", "version": "1.0.0"}]}),
                         (409, "unknown_release"))
        status, body = self.scan("d1", [("libz", "1.0.0")], day=4)
        self.assertEqual((status, body["deployment"]["last_scan_day"]), (200, 4))
        self.assertEqual(self.call("GET", "/deployments/d3", "ops")[1]["deployment"]
                         ["last_scan_day"], None)

    def test_changes(self):
        status, body = self.call("POST", "/deployments/d1/changes", "ops",
                                 {"day": 3, "windows": [6, 1]})
        self.assertEqual((status, body["deployment"]["windows"],
                          body["deployment"]["criticality"]), (200, [6, 1], 3))
        self.assertEqual(self.code("POST", "/deployments/d1/changes", "ops", {"day": 3}),
                         (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/deployments/d1/changes", "ops",
                                   {"day": 3, "windows": [1, 1]}), (422, "validation_failed"))

    def test_stale_time(self):
        self.release("libz", "1.0.0", day=5)
        self.assertEqual(self.code("POST", "/releases", "feed",
                                   {"package": "libz", "version": "1.1.0", "day": 4}),
                         (409, "stale_time"))
        # a refusal does not raise the day
        self.assertEqual(self.code("POST", "/releases", "feed",
                                   {"package": "libz", "version": "1.0.0", "day": 9}),
                         (409, "already_released"))
        self.assertEqual(self.release("libz", "1.1.0", day=6)[0], 201)

    def test_paging(self):
        self.release("libz", "1.0.0")
        for deployment_id in ("d1", "d2", "d3"):
            self.scan(deployment_id, [("libz", "1.0.0")])
        for advisory_id in ("A1", "A2"):
            self.advisory(advisory_id, "libz", [{"introduced": None, "fixed": None}])
        body = self.exposures(query="?limit=2")[1]
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in body["exposures"]],
                         [("d1", "A1"), ("d1", "A2")])
        self.assertTrue(body["has_more"])
        body = self.exposures(query="?limit=2&after=d1/A2")[1]
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in body["exposures"]],
                         [("d2", "A1"), ("d2", "A2")])
        self.assertTrue(body["has_more"])
        body = self.exposures(query="?after=d2/A2")[1]
        self.assertEqual(len(body["exposures"]), 2)
        self.assertFalse(body["has_more"])
        body = self.exposures("team1")[1]
        self.assertEqual({r["deployment_id"] for r in body["exposures"]}, {"d1", "d3"})
        self.assertEqual(len(self.exposures(query="?deployment_id=d2")[1]["exposures"]), 2)
        self.assertEqual(self.code("GET", "/exposures?deployment_id=d2", "team1"),
                         (404, "not_found"))
        for query in ("?limit=0", "?limit=501", "?limit=x", "?after=d1", "?after=d1/A1/x"):
            self.assertEqual(self.code("GET", f"/exposures{query}", "ops"),
                             (422, "validation_failed"), query)

    # ---- §12: retries ---------------------------------------------------------------------

    def test_idempotency(self):
        body = {"package": "libz", "version": "1.0.0", "day": 3}
        first = self.call("POST", "/releases", "feed", body, key="r1")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.call("POST", "/releases", "feed", dict(reversed(body.items())),
                                   key="r1"), first)
        self.assertEqual(self.code("POST", "/releases", "feed", dict(body, day=4), key="r1"),
                         (409, "idempotency_key_reuse"))
        # refusals are replayed; a repeat comes before stale_time
        refused = self.call("POST", "/releases", "feed", body, key="r2")
        self.assertEqual(refused[1]["error"]["code"], "already_released")
        self.release("libz", "2.0.0", day=8)
        self.assertEqual(self.call("POST", "/releases", "feed", body, key="r2"), refused)
        self.assertEqual(self.call("POST", "/releases", "feed", body, key="r1"), first)
        # keys belong to the caller, not its token
        self.call("POST", "/tokens", "ops", {"role": "feed", "token": "feed2", "day": 8})
        self.assertEqual(self.call("POST", "/releases", "feed2", body, key="r1"), first)
        for bad in ("", "x" * 201):
            self.assertEqual(self.code("POST", "/releases", "feed2", body, key=bad),
                             (422, "validation_failed"))

    def test_plan_repeat_does_not_plan_twice(self):
        first = self.call("POST", "/plans", "ops", {"day": 0, "slots": 3}, key="p")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 0, "slots": 3}, key="p"),
                         first)
        self.assertEqual(self.code("POST", "/plans", "ops", {"day": 0, "slots": 3}),
                         (409, "already_planned"))

    # ---- durability, §13 ------------------------------------------------------------------

    def test_restart_and_transfer(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.1.0")
        self.scan("d1", [("libz", "1.0.0")], day=1)
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], day=2)
        answer = self.call("POST", "/plans", "ops", {"day": 3, "slots": 2}, key="p3")
        exported = self.service.handle("GET", "/_test/export", Headers(), b"")[1]

        restarted = Service(self.folder.name)
        self.assertEqual(restarted.handle("GET", "/_test/export", Headers(), b"")[1], exported)
        self.service.log.close()
        self.service = restarted
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 3, "slots": 2}, key="p3"),
                         answer)

        self.call("POST", "/_test/reset", body=RESET)
        tampered = exported.replace('"day":3', '"day":4')
        self.assertEqual(self.code("POST", "/_test/import", raw=tampered.encode()),
                         (422, "validation_failed"))
        self.assertEqual(self.code("GET", "/advisories/A1", "ops"), (404, "not_found"))
        self.assertEqual(self.call("POST", "/_test/import", raw=exported.encode())[0], 204)
        self.assertEqual(self.service.handle("GET", "/_test/export", Headers(), b"")[1],
                         exported)
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 3, "slots": 2}, key="p3"),
                         answer)

    def test_torn_log_tail_is_dropped(self):
        self.release("libz", "1.0.0")
        with open(self.service.log.path, "ab") as log:
            log.write(b'{"caller":"feed","key"')
        restarted = Service(self.folder.name)
        self.assertEqual(len(restarted.records), 1)
        self.service.log.close()
        self.service = restarted
        self.assertEqual(self.release("libz", "1.1.0")[0], 201)
        self.assertEqual(len(Service(self.folder.name).records), 2)

    # ---- §10, §14: plans ------------------------------------------------------------------

    def test_plan_closes_the_most_weight_per_upgrade(self):
        for version in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
            self.release("libz", version)
        self.release("liba", "1.0.0")
        self.release("liba", "1.1.0")
        self.scan("d1", [("libz", "1.0.0"), ("liba", "1.0.0")])
        self.scan("d3", [("libz", "1.0.0")])
        self.scan("d2", [("libz", "1.0.0")])      # windows [1]: not on day 0
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.2.0"}], severity=50)
        self.advisory("A2", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=95)
        self.advisory("A3", "liba", [{"introduced": None, "fixed": "1.1.0"}], severity=10)
        self.advisory("A4", "libz", [{"introduced": "1.0.0", "fixed": None}], severity=99)
        status, body = self.call("POST", "/plans", "ops", {"day": 0, "slots": 2})
        # libz: 1.2.0 and 2.0.0 both close A1 and A2 (A4 has no fix); the newer one wins.
        # d1 (criticality 3) gains more than d3 (1); both gain more than d1's liba (severity 10)
        self.assertEqual((status, body["plan"]["upgrades"]), (201, [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "2.0.0"},
            {"deployment_id": "d3", "ecosystem": "plain", "package": "libz", "version": "2.0.0"}]))
        # with room for all, every candidate gets its upgrade (rule 4)
        upgrades = self.call("POST", "/plans", "ops", {"day": 7, "slots": 10})[1]["plan"][
            "upgrades"]
        self.assertEqual([(u["deployment_id"], u["package"], u["version"]) for u in upgrades],
                         [("d1", "libz", "2.0.0"), ("d3", "libz", "2.0.0"),
                          ("d1", "liba", "1.1.0")])

    def test_plan_avoids_a_version_that_opens_a_worse_exposure(self):
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.release("libz", version)
        self.scan("d1", [("libz", "1.0.0")])
        self.advisory("A1", "libz", [{"introduced": "1.0.0", "fixed": "1.1.0"}], severity=30)
        self.advisory("A2", "libz", [{"introduced": "1.2.0", "fixed": None}], severity=90)
        upgrades = self.call("POST", "/plans", "ops", {"day": 0, "slots": 1})[1]["plan"][
            "upgrades"]
        self.assertEqual(upgrades, [{"deployment_id": "d1", "ecosystem": "plain",
                                     "package": "libz", "version": "1.1.0"}])


if __name__ == "__main__":
    unittest.main()
