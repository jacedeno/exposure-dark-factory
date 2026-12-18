"""Unit tests of yanks and freezes (spec stage 2, "Yanked releases" and "Freezes"; D-32..D-36)."""
from __future__ import annotations

import unittest

from app.service import Service

from .base import Harness


class YankTest(Harness):
    def yank(self, package, version, day=0, ecosystem=None, token="feed", key=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.call("POST", "/yanks", token, body, key=key)

    def test_yank(self):
        self.release("libz", "2.0", ecosystem="heron")
        self.assertEqual(self.yank("libz", "2.0.0", day=9, ecosystem="heron"),
                         (200, {"yank": {"ecosystem": "heron", "package": "libz",
                                         "version": "2.0", "day": 9}}))
        self.assertEqual(self.code("POST", "/yanks", "feed", {
            "ecosystem": "heron", "package": "libz", "version": "2", "day": 9}),
            (409, "already_yanked"))
        self.assertEqual(self.code("POST", "/yanks", "feed", {
            "ecosystem": "crane", "package": "libz", "version": "2.0", "day": 9}),
            (409, "unknown_release"))
        self.assertEqual(self.code("POST", "/yanks", "feed", {
            "package": "libz", "version": "2.0.0", "day": 9}), (409, "unknown_release"))
        # a yank raises the highest day
        self.assertEqual(self.code("POST", "/releases", "feed", {
            "package": "libz", "version": "2.0.0", "day": 8}), (409, "stale_time"))

    def test_yank_checks(self):
        self.release("libz", "1.0.0")
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        self.assertEqual(self.code("POST", "/yanks", None, body), (401, "unauthenticated"))
        for token in ("ops", "scan", "team1"):
            self.assertEqual(self.code("POST", "/yanks", token, body), (403, "forbidden"))
        for bad in (dict(body, extra=1), dict(body, version="1.0"), dict(body, ecosystem=None),
                    {"package": "libz", "day": 0}):
            self.assertEqual(self.code("POST", "/yanks", "feed", bad),
                             (422, "validation_failed"), bad)
        self.assertEqual(self.code("POST", "/yanks", "feed", body, key=False),
                         (422, "validation_failed"))
        first = self.call("POST", "/yanks", "feed", body, key="y")
        self.assertEqual(first[0], 200)
        self.assertEqual(self.call("POST", "/yanks", "feed", body, key="y"), first)

    def test_plans_never_upgrade_to_a_yanked_release(self):
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.release("libz", version)
        self.scan("d1", [("libz", "1.0.0")])
        self.advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}])
        self.yank("libz", "1.1.0")
        self.yank("libz", "1.2.0")
        self.assertEqual(self.call("POST", "/plans", "ops", {"day": 0, "slots": 5})[1]["plan"]
                         ["upgrades"], [])
        # a scan may still report a yanked release
        self.assertEqual(self.scan("d1", [("libz", "1.2.0")], day=1)[0], 200)


class FreezeTest(Harness):
    def freeze(self, deployment_id, start, until, day=0, token="ops", key=None):  # pylint: disable=too-many-arguments,too-many-positional-arguments
        return self.call("POST", "/freezes", token, {"deployment_id": deployment_id,
                                                     "from": start, "until": until,
                                                     "day": day}, key=key)

    def test_freeze(self):
        self.assertEqual(self.freeze("d1", 12, 15, day=10),
                         (201, {"freeze": {"deployment_id": "d1", "from": 12, "until": 15,
                                           "day": 10}}))
        self.assertEqual(self.freeze("d1", 10, 10, day=10, token="team1")[0], 201)
        self.assertEqual(self.code("POST", "/freezes", "team1", {
            "deployment_id": "d2", "from": 10, "until": 10, "day": 10}), (404, "not_found"))
        self.assertEqual(self.code("POST", "/freezes", "ops", {
            "deployment_id": "d9", "from": 10, "until": 10, "day": 10}), (404, "not_found"))
        for token in ("feed", "scan"):
            self.assertEqual(self.code("POST", "/freezes", token, {
                "deployment_id": "d1", "from": 10, "until": 10, "day": 10}), (403, "forbidden"))

    def test_freeze_checks(self):
        body = {"deployment_id": "d1", "from": 5, "until": 6, "day": 5}
        for bad in (dict(body, **{"from": 4}), dict(body, until=4), dict(body, x=1),
                    dict(body, until=5.0), dict(body, deployment_id=1),
                    {"deployment_id": "d1", "from": 5, "day": 5}):
            self.assertEqual(self.code("POST", "/freezes", "ops", bad),
                             (422, "validation_failed"), bad)
        self.assertEqual(self.code("POST", "/freezes", "ops", body, key=False),
                         (422, "validation_failed"))
        self.release("libz", "1.0.0", day=6)
        self.assertEqual(self.code("POST", "/freezes", "ops", body), (409, "stale_time"))
        # a refused deployment is recorded under the key like any state refusal (D-34)
        missing = dict(body, deployment_id="d9", day=6, **{"from": 6})
        refused = self.call("POST", "/freezes", "ops", missing, key="f")
        self.assertEqual(refused[0], 404)
        self.assertEqual(self.call("POST", "/freezes", "ops", missing, key="f"), refused)

    def test_frozen_deployments_get_no_upgrade(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.1.0")
        self.scan("d1", [("libz", "1.0.0")])
        self.scan("d3", [("libz", "1.0.0")])
        self.advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}])
        self.freeze("d1", 0, 0)
        self.freeze("d3", 6, 7)
        upgrades = self.call("POST", "/plans", "ops", {"day": 0, "slots": 5})[1]["plan"][
            "upgrades"]
        self.assertEqual([u["deployment_id"] for u in upgrades], ["d3"])
        upgrades = self.call("POST", "/plans", "ops", {"day": 7, "slots": 5})[1]["plan"][
            "upgrades"]
        self.assertEqual([u["deployment_id"] for u in upgrades], ["d1"])

    def test_yanks_and_freezes_survive_a_restart(self):
        self.release("libz", "1.0.0")
        self.release("libz", "1.1.0")
        self.scan("d1", [("libz", "1.0.0")])
        self.advisory("A1", "libz", [{"introduced": None, "fixed": "1.1.0"}])
        self.call("POST", "/yanks", "feed", {"package": "libz", "version": "1.1.0", "day": 0})
        answer = self.freeze("d3", 0, 0, key="f")
        self.service.log.close()
        self.service = Service(self.folder.name)
        self.assertEqual(self.freeze("d3", 0, 0, key="f"), answer)
        self.assertEqual(self.code("POST", "/yanks", "feed", {
            "package": "libz", "version": "1.1.0", "day": 0}), (409, "already_yanked"))
        self.assertTrue(self.service.state.frozen("d3", 0))


if __name__ == "__main__":
    unittest.main()
