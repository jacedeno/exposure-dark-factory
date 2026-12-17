"""What every service test needs: a fresh service on a temporary folder, and calls to it."""
from __future__ import annotations

import json
import tempfile
import unittest

from app.service import Service

RESET = {
    "teams": [{"team_id": "t1", "token": "team1"}, {"team_id": "t2", "token": "team2"}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t1", "criticality": 1, "windows": [0]},
    ],
    "feed_token": "feed", "scanner_token": "scan", "ops_token": "ops",
}


class Headers(dict):
    def get(self, name, default=None):
        for key, value in self.items():
            if key.lower() == name.lower():
                return value
        return default


class Harness(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.service = Service(self.folder.name)
        self.keys = 0
        self.assertEqual(self.call("POST", "/_test/reset", body=RESET)[0], 204)

    def tearDown(self):
        self.service.log.close()
        self.folder.cleanup()

    def call(self, method, path, token=None, body=None, key=None, raw=None):
        headers = Headers()
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if method == "POST" and not path.startswith("/_test") and key is not False:
            if key is None:
                self.keys += 1
                key = f"k{self.keys}"
            headers["Idempotency-Key"] = key
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None
                                            else b"")
        status, text = self.service.handle(method, path, headers, data)
        return status, (json.loads(text) if text else None)

    def code(self, *args, **kwargs):
        status, body = self.call(*args, **kwargs)
        return status, (body or {}).get("error", {}).get("code")

    def release(self, package, version, day=0, ecosystem=None):
        body = {"package": package, "version": version, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.call("POST", "/releases", "feed", body)

    def advisory(self, advisory_id, package, ranges, severity=75, day=0, likelihood=10,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                 ecosystem=None):
        body = {"advisory_id": advisory_id, "package": package, "ranges": ranges,
                "severity": severity, "likelihood": likelihood, "day": day}
        if ecosystem is not None:
            body["ecosystem"] = ecosystem
        return self.call("POST", "/advisories", "feed", body)

    def scan(self, deployment_id, packages, day=0):
        """`packages` holds (package, version) or (ecosystem, package, version)."""
        entries = [{"package": p[0], "version": p[1]} if len(p) == 2 else
                   {"ecosystem": p[0], "package": p[1], "version": p[2]} for p in packages]
        return self.call("POST", f"/deployments/{deployment_id}/scans", "scan", {
            "day": day, "packages": entries})

    def exposures(self, token="ops", query=""):
        return self.call("GET", f"/exposures{query}", token)
