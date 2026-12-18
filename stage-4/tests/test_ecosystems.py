"""Unit tests of ecosystems in the API (spec stage 2, "Ecosystems" and "Versions"; D-23..D-31)."""
from __future__ import annotations

import unittest

from .base import Harness


class EcosystemTest(Harness):
    def test_ecosystem_field(self):
        status, body = self.release("libz", "2.0", ecosystem="heron")
        self.assertEqual((status, body), (201, {"release": {
            "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0,
            "requires": []}}))
        self.assertEqual(list(body["release"]), ["ecosystem", "package", "version", "day",
                                                 "requires"])
        self.assertEqual(self.release("libz", "1.0.0")[1], {"release": {
            "ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0,
            "requires": []}})
        for bad in (None, "", "Plain", "npm", 1, ["plain"]):
            self.assertEqual(self.code("POST", "/releases", "feed", {
                "ecosystem": bad, "package": "libz", "version": "1.0.0", "day": 0}),
                (422, "validation_failed"), bad)
        status, body = self.advisory("A1", "libz", [{"introduced": "1.0", "fixed": "2.0"}],
                                     ecosystem="heron")
        self.assertEqual(status, 201)
        self.assertEqual(list(body["advisory"])[:3], ["advisory_id", "ecosystem", "package"])
        self.assertEqual(body["advisory"]["ecosystem"], "heron")
        self.assertEqual(self.advisory("A2", "libz", [{"introduced": None, "fixed": "1.1.0"}])
                         [1]["advisory"]["ecosystem"], "plain")

    def test_versions_follow_the_ecosystem(self):
        self.assertEqual(self.code("POST", "/releases", "feed",
                                   {"package": "libz", "version": "2.0", "day": 0}),
                         (422, "validation_failed"))
        self.assertEqual(self.release("libz", "2.0", ecosystem="crane")[0], 201)
        self.assertEqual(self.code("POST", "/releases", "feed", {
            "ecosystem": "crane", "package": "libz", "version": "1." + "1" * 63, "day": 0}),
            (422, "validation_failed"))
        # a range's bounds are in its advisory's ecosystem
        self.assertEqual(self.advisory("A1", "libz", [{"introduced": "1.0rc1", "fixed": None}],
                                       ecosystem="wren")[0], 422)
        self.assertEqual(self.advisory("A1", "libz", [{"introduced": "1.0rc1", "fixed": None}],
                                       ecosystem="heron")[0], 201)
        # introduced must be older than fixed, in the ecosystem's order
        self.assertEqual(self.advisory("A2", "libz", [{"introduced": "2.0", "fixed": "2.0.0"}],
                                       ecosystem="heron")[0], 422)
        self.assertEqual(self.advisory("A2", "libz", [{"introduced": "2.0", "fixed": "2.0rc1"}],
                                       ecosystem="heron")[0], 422)

    def test_same_version_is_released_once(self):
        self.assertEqual(self.release("libz", "2.0", ecosystem="heron")[0], 201)
        for text in ("2.0.0", "2", "0!2.0"):
            self.assertEqual(self.code("POST", "/releases", "feed", {
                "ecosystem": "heron", "package": "libz", "version": text, "day": 0}),
                (409, "already_released"), text)
        self.assertEqual(self.release("libz", "2.0", ecosystem="crane")[0], 201)

    def test_scan_and_records_keep_the_text(self):
        self.release("libz", "1.0", ecosystem="heron")
        self.release("libz", "1.0-1", ecosystem="crane")
        self.release("liba", "1.0.0", ecosystem="wren")
        self.release("libz", "1.0.0")
        status, body = self.scan("d1", [("heron", "libz", "1.0.0"), ("crane", "libz", "1.0-1"),
                                        ("libz", "1.0.0"), ("wren", "liba", "1.0.0+b7")])
        self.assertEqual(status, 200)
        self.assertEqual(body["deployment"]["packages"], [
            {"ecosystem": "crane", "package": "libz", "version": "1.0-1"},
            {"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
            {"ecosystem": "wren", "package": "liba", "version": "1.0.0+b7"}])
        # the same name in two ecosystems is two packages; the same one twice is not allowed
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan", {
            "day": 0, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0"},
                                   {"ecosystem": "heron", "package": "libz", "version": "1"}]}),
            (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan", {
            "day": 0, "packages": [{"package": "libz", "version": "1.0.0"},
                                   {"ecosystem": "plain", "package": "libz",
                                    "version": "1.0.0"}]}),
            (422, "validation_failed"))
        self.assertEqual(self.code("POST", "/deployments/d1/scans", "scan", {
            "day": 0, "packages": [{"ecosystem": "wren", "package": "libz",
                                    "version": "1.0.0"}]}),
            (409, "unknown_release"))

        # an exposure keeps its identity when the version is written another way (D-31)
        self.advisory("A1", "libz", [{"introduced": None, "fixed": "2.0"}], ecosystem="heron",
                      day=2, severity=95)
        row = self.exposures()[1]["exposures"]
        self.assertEqual(row, [{"deployment_id": "d1", "advisory_id": "A1",
                                "ecosystem": "heron", "package": "libz", "version": "1.0.0",
                                "via": ["libz"], "opened_day": 2, "fix_by": 9, "exploited": False,
                                "overdue": False, "accepted_until": None}])
        self.scan("d1", [("heron", "libz", "0!1")], day=3)
        row = self.exposures()[1]["exposures"][0]
        self.assertEqual((row["version"], row["opened_day"]), ("0!1", 2))

    def test_exposures_ecosystem_filter(self):
        for ecosystem, version in (("heron", "1.0"), ("crane", "1.0"), ("wren", "1.0.0")):
            self.release("libz", version, ecosystem=ecosystem)
        self.scan("d1", [("heron", "libz", "1.0"), ("crane", "libz", "1.0")])
        self.scan("d2", [("wren", "libz", "1.0.0"), ("crane", "libz", "1.0")])
        self.advisory("H", "libz", [{"introduced": None, "fixed": None}], ecosystem="heron")
        self.advisory("C", "libz", [{"introduced": None, "fixed": None}], ecosystem="crane")
        self.advisory("W", "libz", [{"introduced": None, "fixed": None}], ecosystem="wren")
        pairs = lambda q: [(r["deployment_id"], r["advisory_id"])  # noqa: E731
                           for r in self.exposures(query=q)[1]["exposures"]]
        self.assertEqual(pairs(""), [("d1", "C"), ("d1", "H"), ("d2", "C"), ("d2", "W")])
        self.assertEqual(pairs("?ecosystem=crane"), [("d1", "C"), ("d2", "C")])
        self.assertEqual(pairs("?ecosystem=plain"), [])
        body = self.exposures(query="?ecosystem=crane&limit=1")[1]
        self.assertEqual((len(body["exposures"]), body["has_more"]), (1, True))
        self.assertEqual(pairs("?ecosystem=crane&after=d1/C"), [("d2", "C")])
        self.assertEqual(pairs("?ecosystem=crane&deployment_id=d2"), [("d2", "C")])
        for query in ("?ecosystem=", "?ecosystem=Plain", "?ecosystem=npm"):
            self.assertEqual(self.code("GET", f"/exposures{query}", "ops"),
                             (422, "validation_failed"), query)
        # the deployment's 404 comes first (D-27)
        self.assertEqual(self.code("GET", "/exposures?deployment_id=zz&ecosystem=x", "ops"),
                         (404, "not_found"))

    def test_plan_names_the_release_as_released(self):
        self.release("libz", "1.0", ecosystem="heron")
        self.release("libz", "1.1.0", ecosystem="heron")
        self.scan("d1", [("heron", "libz", "1.0.0")])
        self.advisory("A1", "libz", [{"introduced": None, "fixed": "1.1"}], ecosystem="heron")
        upgrades = self.call("POST", "/plans", "ops", {"day": 0, "slots": 1})[1]["plan"][
            "upgrades"]
        self.assertEqual(upgrades, [{"deployment_id": "d1", "ecosystem": "heron",
                                     "package": "libz", "version": "1.1.0"}])


if __name__ == "__main__":
    unittest.main()
