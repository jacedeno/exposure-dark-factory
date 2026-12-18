"""Unit tests of reading the past (spec stage 3, "Reading the past"; D-57..D-63).

The oracle: a second service told only the requests of days up to D, then one change that
changes nothing on day D, answers now what the first must answer `as_of` D.
"""
from __future__ import annotations

import random
import tempfile
import unittest

from app.service import Service

from .base import RESET, Harness, Headers

PACKAGES = ("liba", "libb", "libc", "app", "web")
VERSIONS = ("1.0.0", "1.1.0", "1.2.0", "2.0.0", "2.1.0")


def history(seed: int) -> list[tuple[str, str, dict]]:
    """A random quarter of requests: (path, token, body), days never going back."""
    rng = random.Random(seed)
    calls = [("/releases", "feed", {"package": p, "version": v, "day": 0, "requires": [
        {"package": q, "range": {"introduced": rng.choice((None, "1.1.0")), "fixed": None}}
        for q in rng.sample([q for q in PACKAGES if q != p], rng.randint(0, 2))]})
        for p in PACKAGES for v in VERSIONS]
    advisories, day = 0, 0
    for _ in range(80):
        day += rng.choice((0, 0, 1, 1, 2, 3))
        what = rng.random()
        if what < 0.2:
            advisories += 1
            low, high = sorted(rng.sample(range(len(VERSIONS)), 2))
            calls.append(("/advisories", "feed", {
                "advisory_id": f"A{advisories}", "package": rng.choice(PACKAGES),
                "ranges": [{"introduced": VERSIONS[low] if rng.random() < .5 else None,
                            "fixed": VERSIONS[high]}],
                "severity": rng.choice((30, 50, 75, 95)), "likelihood": 1, "day": day}))
        elif what < 0.3 and advisories:
            calls.append((f"/advisories/A{rng.randint(1, advisories)}/exploited", "feed",
                          {"day": day}))
        elif what < 0.4:
            calls.append((f"/deployments/{rng.choice(('d1', 'd2', 'd3'))}/changes", "ops",
                          rng.choice(({"criticality": rng.randint(1, 5)},
                                      {"windows": [rng.randint(0, 6)]})) | {"day": day}))
        else:
            calls.append((f"/deployments/{rng.choice(('d1', 'd2', 'd3'))}/scans", "scan", {
                "day": day, "packages": [{"package": p, "version": rng.choice(VERSIONS)}
                                         for p in rng.sample(PACKAGES, rng.randint(0, 5))]}))
    return calls


class Oracle:
    """A service told only what was accepted up to a day."""

    def __init__(self, calls, day):
        self.folder = tempfile.TemporaryDirectory()  # pylint: disable=consider-using-with
        self.service = Service(self.folder.name)
        self.service.handle("POST", "/_test/reset", Headers(), _json(RESET))
        for i, (path, token, body) in enumerate(calls):
            if body["day"] <= day:
                self.post(path, token, body, f"k{i}")
        criticality = self.service.state.deployments["d1"].criticality
        self.post("/deployments/d1/changes", "ops", {"criticality": criticality, "day": day},
                  "same")

    def post(self, path, token, body, key):
        headers = Headers({"Authorization": f"Bearer {token}", "Idempotency-Key": key})
        return self.service.handle("POST", path, headers, _json(body))

    def get(self, path, token="ops"):
        return self.service.handle("GET", path, Headers({"Authorization": f"Bearer {token}"}),
                                   b"")

    def close(self):
        self.service.log.close()
        self.folder.cleanup()


def _json(body) -> bytes:
    import json  # pylint: disable=import-outside-toplevel
    return json.dumps(body).encode()


READS = ("/summary", "/exposures", "/exposures?limit=2", "/exposures?deployment_id=d2",
         "/exposures?after=d1/A3&limit=3", "/exposures?ecosystem=plain",
         "/deployments/d1", "/deployments/d2", "/deployments/d3")


class AsOfTest(Harness):
    def get(self, path, token="ops"):
        return self.service.handle("GET", path, Headers({"Authorization": f"Bearer {token}"}),
                                   b"")

    def play(self, calls):
        for i, (path, token, body) in enumerate(calls):
            self.call("POST", path, token, body, key=f"k{i}")

    def test_against_the_oracle(self):
        for seed in range(6):
            calls = history(seed)
            self.service.handle("POST", "/_test/reset", Headers(), _json(RESET))
            self.play(calls)
            highest = self.service.state.highest_day
            for day in range(highest + 1):
                oracle = Oracle(calls, day)
                try:
                    for read in READS:
                        mark = "&" if "?" in read else "?"
                        self.assertEqual(self.get(f"{read}{mark}as_of={day}"),
                                         oracle.get(read), (seed, day, read))
                    self.assertEqual(self.get(f"/exposures?as_of={day}", "team1"),
                                     oracle.get("/exposures", "team1"), (seed, day))
                finally:
                    oracle.close()
            self.assertEqual(self.get(f"/summary?as_of={highest}"), self.get("/summary"))

    def test_after_a_restart(self):
        calls = history(7)
        self.play(calls)
        highest = self.service.state.highest_day
        before = [self.get(f"{r}{'&' if '?' in r else '?'}as_of={d}")
                  for d in range(highest + 1) for r in READS]
        self.service.log.close()
        self.service = Service(self.folder.name)
        self.assertEqual([self.get(f"{r}{'&' if '?' in r else '?'}as_of={d}")
                          for d in range(highest + 1) for r in READS], before)

    def test_validation_and_order(self):
        self.play(history(3)[:40])
        highest = self.service.state.highest_day
        for bad in ("", "-1", "+1", " 1", "1.0", "x", "1e2", str(highest + 1), "٣",
                    "9" * 30):
            for path in ("/summary", "/exposures", "/deployments/d1"):
                self.assertEqual(self.code("GET", f"{path}?as_of={bad}", "ops"),
                                 (422, "validation_failed"), (path, bad))
        self.assertEqual(self.call("GET", f"/summary?as_of={highest}", "ops")[0], 200)
        self.assertEqual(self.call("GET", "/summary?as_of=0", "ops")[1]["day"], 0)
        # checked after limit, after and ecosystem; after the 404 of a deployment
        self.assertIn("limit", self.call("GET", "/exposures?limit=0&as_of=x", "ops")[1]
                      ["error"]["message"])
        self.assertIn("after", self.call("GET", "/exposures?after=x&as_of=x", "ops")[1]
                      ["error"]["message"])
        self.assertIn("ecosystem", self.call("GET", "/exposures?ecosystem=x&as_of=x", "ops")[1]
                      ["error"]["message"])
        self.assertEqual(self.code("GET", "/exposures?deployment_id=zz&as_of=x", "ops"),
                         (404, "not_found"))
        self.assertEqual(self.code("GET", "/deployments/zz?as_of=x", "ops"), (404, "not_found"))
        self.assertEqual(self.code("GET", "/deployments/d2?as_of=x", "team1"),
                         (404, "not_found"))
        self.assertEqual(self.code("GET", "/summary?as_of=x", "team1"), (403, "forbidden"))
        self.assertEqual(self.code("GET", "/summary?as_of=x"), (401, "unauthenticated"))

    def test_after_a_reset_only_day_zero(self):
        self.assertEqual(self.call("GET", "/summary?as_of=0", "ops")[1], {
            "day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0})
        self.assertEqual(self.code("GET", "/summary?as_of=1", "ops"), (422, "validation_failed"))
        self.assertEqual(self.call("GET", "/deployments/d1?as_of=0", "ops")[1]["deployment"]
                         ["last_scan_day"], None)


if __name__ == "__main__":
    unittest.main()
