"""Unit tests of importing what the stage-1 service exported (spec stage 2, "Upgrades"; D-40).

`stage1_export.json` was exported by the frozen stage-1 service (9c7d37c6): a reset, two
releases, a refused release, a scan, an advisory, a new feed token and a plan for day 3."""
from __future__ import annotations

import json
import pathlib
import unittest

from .base import Harness, Headers

STAGE_1 = (pathlib.Path(__file__).parent / "stage1_export.json").read_text()


class Stage1ImportTest(Harness):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.call("POST", "/_test/import", raw=STAGE_1.encode())[0], 204)

    def replay(self, token, path, body, key):
        headers = Headers({"Authorization": f"Bearer {token}", "Idempotency-Key": key})
        return self.service.handle("POST", path, headers, json.dumps(body).encode())

    def test_responses_repeat_byte_for_byte(self):
        self.assertEqual(self.replay("feed2", "/releases",
                                     {"package": "libz", "version": "1.0.0", "day": 0}, "r1"),
                         (201, '{"release":{"package":"libz","version":"1.0.0","day":0}}'))
        self.assertEqual(self.replay("feed2", "/releases",
                                     {"package": "libz", "version": "1.1.0", "day": 1}, "r3"),
                         (409, '{"error":{"code":"already_released","message":'
                               '"libz 1.1.0 is released"}}'))
        self.assertEqual(self.replay("ops", "/plans", {"day": 3, "slots": 2}, "p3"),
                         (201, '{"plan":{"day":3,"slots":2,"upgrades":[{"deployment_id":"d1",'
                               '"package":"libz","version":"1.1.0"}]}}'))

    def test_the_quarter_continues_in_plain(self):
        self.assertEqual(self.code("POST", "/releases", "feed", {
            "package": "libz", "version": "2.0.0", "day": 3}), (401, "unauthenticated"))
        self.assertEqual(self.code("POST", "/releases", "feed2", {
            "package": "libz", "version": "2.0.0", "day": 2}), (409, "stale_time"))
        self.assertEqual(self.code("POST", "/releases", "feed2", {
            "ecosystem": "plain", "package": "libz", "version": "1.1.0", "day": 3}),
            (409, "already_released"))
        self.assertEqual(self.code("POST", "/plans", "ops", {"day": 3, "slots": 2}),
                         (409, "already_planned"))
        self.assertEqual(self.exposures()[1]["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "via": ["libz"], "opened_day": 2, "fix_by": 32, "exploited": False,
            "overdue": False, "accepted_until": None}])
        self.assertEqual(self.call("GET", "/advisories/A1", "ops")[1]["advisory"]["ecosystem"],
                         "plain")
        self.assertEqual(self.call("GET", "/deployments/d1", "ops")[1]["deployment"]
                         ["packages"], [{"ecosystem": "plain", "package": "libz",
                                         "version": "1.0.0"}])
        self.assertEqual(self.call("POST", "/yanks", "feed2", {
            "package": "libz", "version": "1.1.0", "day": 3})[1]["yank"]["ecosystem"], "plain")

    def test_the_floor(self):
        """D-62, D-71: nothing before the document's highest day (3)."""
        self.assertEqual(self.code("GET", "/summary?as_of=2", "ops"), (422, "validation_failed"))
        self.assertEqual(self.call("GET", "/summary?as_of=3", "ops")[1]["day"], 3)
        self.call("POST", "/_test/reset", body=json.loads(STAGE_1)["content"]["base"])
        self.assertEqual(self.call("GET", "/summary?as_of=0", "ops")[0], 200)

    def test_stage_4_export_round_trips(self):
        self.call("POST", "/freezes", "ops", {"deployment_id": "d1", "from": 4, "until": 5,
                                              "day": 4})
        exported = self.service.handle("GET", "/_test/export", Headers(), b"")[1]
        self.assertEqual(json.loads(exported)["format"], "exposure-export/4")
        self.call("POST", "/_test/reset", body=json.loads(STAGE_1)["content"]["base"])
        self.assertEqual(self.call("POST", "/_test/import", raw=exported.encode())[0], 204)
        self.assertEqual(self.service.handle("GET", "/_test/export", Headers(), b"")[1],
                         exported)
        self.assertTrue(self.service.state.frozen("d1", 5))
        self.assertEqual(self.code("GET", "/summary?as_of=2", "ops"), (422, "validation_failed"))

    def test_a_tampered_stage_1_document_is_refused(self):
        self.call("POST", "/_test/reset", body=json.loads(STAGE_1)["content"]["base"])
        for document in (STAGE_1.replace('"day":3', '"day":4'),
                         STAGE_1.replace("exposure-export/1", "exposure-export/2"),
                         STAGE_1.replace("exposure-export/1", "exposure-export/4")):
            self.assertEqual(self.code("POST", "/_test/import", raw=document.encode()),
                             (422, "validation_failed"))
        self.assertEqual(self.code("GET", "/advisories/A1", "ops"), (404, "not_found"))


if __name__ == "__main__":
    unittest.main()
