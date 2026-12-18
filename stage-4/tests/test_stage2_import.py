"""Unit tests of importing what the stage-2 service exported (spec stage 3, "Upgrades"; D-70).

`stage2_export.json` was exported by the frozen stage-2 service (dc78c437): a reset, releases
in wren and plain, a refused release, a scan, an advisory, a change, a freeze, a yank, a new
feed token and a plan for day 3."""
from __future__ import annotations

import json
import pathlib
import unittest

from app.service import Service

from .base import Harness, Headers

STAGE_2 = (pathlib.Path(__file__).parent / "stage2_export.json").read_text()


class Stage2ImportTest(Harness):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.call("POST", "/_test/import", raw=STAGE_2.encode())[0], 204)

    def replay(self, token, path, body, key):
        headers = Headers({"Authorization": f"Bearer {token}", "Idempotency-Key": key})
        return self.service.handle("POST", path, headers, json.dumps(body).encode())

    def test_responses_repeat_byte_for_byte(self):
        self.assertEqual(self.replay("feed2", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}, "r1"),
            (201, '{"release":{"ecosystem":"wren","package":"libz","version":"1.0.0",'
                  '"day":0}}'))
        self.assertEqual(self.replay("feed2", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.1.0+b", "day": 1}, "r4"),
            (409, '{"error":{"code":"already_released","message":'
                  '"wren libz 1.1.0+b is released"}}'))
        self.assertEqual(self.replay("ops", "/plans", {"day": 3, "slots": 2}, "p3"),
                         (201, '{"plan":{"day":3,"slots":2,"upgrades":[{"deployment_id":"d1",'
                               '"ecosystem":"wren","package":"libz","version":"1.1.0"}]}}'))
        self.assertEqual(self.replay("feed2", "/releases", {
            "ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0,
            "requires": []}, "r1"), (409, '{"error":{"code":"idempotency_key_reuse",'
                                         '"message":"this key was used with another '
                                         'request"}}'))

    def test_the_quarter_continues(self):
        state = self.service.state
        self.assertEqual(state.highest_day, 3)
        self.assertEqual(state.release(("wren", "libz"), ((1, 1, 0), 1, ())).requires, ())
        self.assertTrue(state.release(("wren", "libz"), ((1, 0, 0), 1, ())).yanked)
        self.assertTrue(state.frozen("d2", 5))
        self.assertEqual(self.code("POST", "/releases", "feed", {
            "package": "x", "version": "1.0.0", "day": 3}), (401, "unauthenticated"))
        self.assertEqual(self.code("POST", "/plans", "ops", {"day": 3, "slots": 1}),
                         (409, "already_planned"))
        status, body = self.call("POST", "/releases", "feed2", {
            "ecosystem": "wren", "package": "app", "version": "2.0.0", "day": 4,
            "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]})
        self.assertEqual((status, body["release"]["requires"][0]["package"]), (201, "libz"))
        rows = self.exposures()[1]["exposures"]
        self.assertEqual(rows, [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "version": "1.0.0", "via": ["libz"], "opened_day": 2, "fix_by": 32,
            "exploited": False, "overdue": False, "accepted_until": None}])
        self.assertEqual(self.call("GET", "/deployments/d1", "ops")[1]["deployment"]
                         ["criticality"], 4)

    def test_the_floor(self):
        self.call("POST", "/deployments/d1/changes", "ops", {"criticality": 1, "day": 5})
        for day in (0, 1, 2):
            self.assertEqual(self.code("GET", f"/summary?as_of={day}", "ops"),
                             (422, "validation_failed"))
            self.assertEqual(self.code("GET", f"/exposures?as_of={day}", "ops"),
                             (422, "validation_failed"))
            self.assertEqual(self.code("GET", f"/deployments/d1?as_of={day}", "ops"),
                             (422, "validation_failed"))
        self.assertEqual(self.call("GET", "/deployments/d1?as_of=3", "ops")[1]["deployment"]
                         ["criticality"], 4)
        self.assertEqual(self.call("GET", "/deployments/d1?as_of=5", "ops")[1]["deployment"]
                         ["criticality"], 1)
        self.assertEqual(self.call("GET", "/summary?as_of=4", "ops")[1]["risk"], 4 * 75)
        # a stage-3 export keeps the floor and every answer
        exported = self.service.handle("GET", "/_test/export", Headers(), b"")[1]
        reads = [self.call("GET", f"/summary?as_of={day}", "ops") for day in range(6)]
        self.call("POST", "/_test/reset", body=json.loads(STAGE_2)["content"]["base"])
        self.assertEqual(self.call("GET", "/summary?as_of=0", "ops")[0], 200)
        self.assertEqual(self.call("POST", "/_test/import", raw=exported.encode())[0], 204)
        self.assertEqual([self.call("GET", f"/summary?as_of={day}", "ops")
                          for day in range(6)], reads)
        self.assertEqual(self.service.handle("GET", "/_test/export", Headers(), b"")[1],
                         exported)

    def test_the_floor_survives_a_restart(self):
        self.service.log.close()
        self.service = Service(self.folder.name)
        self.assertEqual(self.code("GET", "/summary?as_of=2", "ops"), (422, "validation_failed"))
        self.assertEqual(self.call("GET", "/summary?as_of=3", "ops")[0], 200)

    def test_a_tampered_document_is_refused(self):
        self.call("POST", "/_test/reset", body=json.loads(STAGE_2)["content"]["base"])
        for document in (STAGE_2.replace('"day":3', '"day":4'),
                         STAGE_2.replace("exposure-export/2", "exposure-export/4"),
                         STAGE_2.replace("exposure-export/2", "exposure-export/1")):
            self.assertEqual(self.code("POST", "/_test/import", raw=document.encode()),
                             (422, "validation_failed"))
        self.assertEqual(self.code("GET", "/advisories/A1", "ops"), (404, "not_found"))


if __name__ == "__main__":
    unittest.main()
