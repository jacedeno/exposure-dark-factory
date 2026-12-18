"""Unit tests of importing what the stage-3 service exported (spec stage 4, "Upgrades"; D-89,
D-94).

`stage3_export.json` was exported by the frozen stage-3 service (50c1d101) after a reset,
releases in wren and plain, two advisories, scans, an exploit flag, a change, a freeze, a plan
for day 3, a refused scan and a scan on day 5. `stage3_reads.json` holds every request it was
sent with its answer, and what it answered to reads (now and `as_of` every day)."""
from __future__ import annotations

import json
import pathlib
import unittest

from app.service import Service

from .base import Harness, Headers

HERE = pathlib.Path(__file__).parent
STAGE_3 = (HERE / "stage3_export.json").read_text()
TOLD = json.loads((HERE / "stage3_reads.json").read_text())


def stage_4_text(path: str, text: str) -> str:
    """What stage 3 answered, with the keys stage 4 adds to its records (D-77, D-91)."""
    if path.startswith("/exposures"):
        return text.replace('"overdue":false}', '"overdue":false,"accepted_until":null}') \
                   .replace('"overdue":true}', '"overdue":true,"accepted_until":null}')
    if path.startswith("/advisories"):
        return text[:-2] + ',"amended_day":null,"withdrawn_day":null}}'
    return text


class Stage3ImportTest(Harness):
    def setUp(self):
        super().setUp()
        self.assertEqual(self.call("POST", "/_test/import", raw=STAGE_3.encode())[0], 204)

    def get(self, path):
        return self.service.handle("GET", path, Headers({"Authorization": "Bearer ops"}), b"")

    def test_responses_repeat_byte_for_byte(self):
        for told in TOLD["answers"]:
            headers = Headers({"Authorization": f"Bearer {told['token']}",
                               "Idempotency-Key": told["key"]})
            self.assertEqual(self.service.handle("POST", told["path"], headers,
                                                 json.dumps(told["body"]).encode()),
                             (told["status"], told["response"]), told["path"])

    def test_reads_answer_what_stage_3_answered(self):
        for path, (status, text) in TOLD["reads"].items():
            self.assertEqual(self.get(path), (status, stage_4_text(path, text)), path)

    def test_the_floors(self):
        """D-89: no scan and no `known` before day 5; `as_of` keeps stage 3's floor (0)."""
        packages = [{"ecosystem": "wren", "package": "libz", "version": "1.2.0"}]
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan",
                                   {"day": 4, "packages": packages}), (409, "stale_time"))
        self.assertEqual(self.code("GET", "/exposures?as_of=3&known=4", "ops"),
                         (422, "validation_failed"))
        self.assertEqual(self.code("GET", "/summary?as_of=3&known=4", "ops"),
                         (422, "validation_failed"))
        self.assertEqual(self.get("/summary?as_of=3&known=5"),
                         (200, TOLD["reads"]["/summary?as_of=3"][1]))
        self.assertEqual(self.call("GET", "/summary?as_of=0", "ops")[0], 200)
        self.call("POST", "/advisories", "feed", {
            "advisory_id": "A3", "package": "app", "ranges": [{"introduced": None,
                                                                "fixed": None}],
            "severity": 10, "likelihood": 1, "day": 9})
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan",
                                   {"day": 4, "packages": packages}), (409, "stale_time"))
        self.assertEqual(self.call("POST", "/deployments/d1/scans", "scan",
                                   {"day": 5, "packages": packages})[0], 200)

    def test_the_quarter_continues(self):
        state = self.service.state
        self.assertEqual(state.highest_day, 5)
        status, body = self.call("POST", "/advisories/A2/amendments", "feed",
                                 {"day": 6, "severity": 50})
        self.assertEqual((status, body["advisory"]["amended_day"]), (200, 6))
        rows = self.exposures()[1]["exposures"]
        self.assertEqual([(r["advisory_id"], r["fix_by"]) for r in rows], [("A2", 92), ("A1", 32)])
        self.assertEqual(self.call("POST", "/acceptances", "team1", {
            "deployment_id": "d1", "advisory_id": "A2", "until": 9, "day": 6})[0], 201)
        self.assertEqual(self.exposures()[1]["exposures"][0]["accepted_until"], 9)
        self.assertEqual(self.code("POST", "/advisories/A2/exploited", "feed", {"day": 6}),
                         (409, "already_exploited"))

    def test_the_floors_survive_a_restart_and_a_round_trip(self):
        self.service.log.close()
        self.service = Service(self.folder.name)
        self.assertEqual(self.code("GET", "/summary?as_of=2&known=4", "ops"),
                         (422, "validation_failed"))
        exported = self.service.handle("GET", "/_test/export", Headers(), b"")[1]
        self.assertEqual(json.loads(exported)["format"], "exposure-export/4")
        self.call("POST", "/_test/reset", body=json.loads(STAGE_3)["content"]["base"])
        self.assertEqual(self.call("GET", "/summary?as_of=2&known=4", "ops")[0], 422)
        self.assertEqual(self.call("POST", "/_test/import", raw=exported.encode())[0], 204)
        self.assertEqual(self.service.handle("GET", "/_test/export", Headers(), b"")[1],
                         exported)
        self.assertEqual(self.code("GET", "/summary?as_of=2&known=4", "ops"),
                         (422, "validation_failed"))
        for path, (status, text) in TOLD["reads"].items():
            self.assertEqual(self.get(path), (status, stage_4_text(path, text)), path)

    def test_a_tampered_document_is_refused(self):
        self.call("POST", "/_test/reset", body=json.loads(STAGE_3)["content"]["base"])
        for document in (STAGE_3.replace('"day\\":5', '"day\\":6'),
                         STAGE_3.replace("exposure-export/3", "exposure-export/4"),
                         STAGE_3.replace("exposure-export/3", "exposure-export/2")):
            self.assertNotEqual(document, STAGE_3)
            self.assertEqual(self.code("POST", "/_test/import", raw=document.encode()),
                             (422, "validation_failed"))
        self.assertEqual(self.code("GET", "/advisories/A1", "ops"), (404, "not_found"))


if __name__ == "__main__":
    unittest.main()
