"""The timeline against a brute-force model (stage 4, "Exposures over time", "Late scans",
"Reading what was known", "Accepted risk"; D-80..D-91).

Random histories of releases, advisories, scans (some late), amendments, withdrawals, exploit
flags (some with `since`), criticality changes and acceptances are sent to the service. The
model keeps only the accepted requests in acceptance order and, for every read, works rule 2
out again at every moment of the known prefix, with nothing shared with the service's code.
"""
from __future__ import annotations

import random
import unittest

from .base import Harness

PACKAGES = ("alpha", "beta", "gamma")
DEPLOYMENTS = {"d1": 3, "d2": 5, "d3": 1}         # criticality at the reset (tests/base.py)
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def version(n: int) -> str:
    return f"1.{n}.0"


def number(text: str) -> int:
    return int(text.split(".")[1])


class Model:
    """The accepted requests, in acceptance order, and reads worked out from them alone."""

    def __init__(self):
        self.ops: list[dict] = []

    def add(self, op: dict) -> None:
        self.ops.append({**op, "seq": len(self.ops)})

    def prefix(self, known: int | None) -> list[dict]:
        if known is None:
            return self.ops
        for i, op in enumerate(self.ops):
            if op["day"] > known:
                return self.ops[:i]
        return self.ops

    @staticmethod
    def _last(ops, moment, test):
        found = None
        for op in ops:
            if (op["day"], op["seq"]) <= moment and test(op):
                if found is None or (op["day"], op["seq"]) > (found["day"], found["seq"]):
                    found = op
        return found

    def _advisory_at(self, ops, advisory_id, moment):
        """(ranges, severity) at the moment, or None when it covers nothing then."""
        published = self._last(ops, moment, lambda o: o["kind"] == "advisory"
                               and o["advisory_id"] == advisory_id)
        if published is None:
            return None
        if self._last(ops, moment, lambda o: o["kind"] == "withdrawal"
                      and o["advisory_id"] == advisory_id):
            return None
        ranges, severity = published["ranges"], published["severity"]
        for op in sorted((o for o in ops if o["kind"] == "amendment"
                          and o["advisory_id"] == advisory_id
                          and (o["day"], o["seq"]) <= moment),
                         key=lambda o: (o["day"], o["seq"])):
            ranges = op.get("ranges", ranges)
            severity = op.get("severity", severity)
        return ranges, severity

    def _holds(self, ops, deployment_id, advisory_id, package, moment):
        scan = self._last(ops, moment, lambda o: o["kind"] == "scan"
                          and o["deployment_id"] == deployment_id)
        found = self._advisory_at(ops, advisory_id, moment)
        if scan is None or found is None or package not in scan["packages"]:
            return None
        at = number(scan["packages"][package])
        inside = any((r["introduced"] is None or at >= number(r["introduced"])) and
                     (r["fixed"] is None or at < number(r["fixed"])) for r in found[0])
        return scan if inside else None

    def read(self, day: int, known: int | None) -> tuple[list[dict], dict]:
        """The exposure records and the summary of `day` (as known at the end of `known`)."""
        ops = self.prefix(known)
        moments = sorted((o["day"], o["seq"]) for o in ops if o["day"] <= day)
        end = (day, 1 << 62)
        advisories = {o["advisory_id"]: o for o in ops if o["kind"] == "advisory"}
        rows, summary = [], {"day": day, "open_exposures": 0, "overdue": 0,
                             "exploited_open": 0, "risk": 0}
        for deployment_id in sorted(DEPLOYMENTS):
            for advisory_id in sorted(advisories):
                package = advisories[advisory_id]["package"]
                opened, scan = None, None
                for moment in moments:
                    scan = self._holds(ops, deployment_id, advisory_id, package, moment)
                    if scan is None:
                        opened = None
                    elif opened is None:
                        opened = moment[0]
                if opened is None:
                    continue
                severity = self._advisory_at(ops, advisory_id, end)[1]
                fix_by = opened + next(d for floor, d in BANDS if severity >= floor)
                flag = next((o for o in ops if o["kind"] == "exploited"   # in the prefix,
                             and o["advisory_id"] == advisory_id), None)  # on any day
                exploited = flag is not None and flag.get("since", flag["day"]) <= day
                untils = [o["until"] for o in ops if o["kind"] == "acceptance"
                          and o["deployment_id"] == deployment_id
                          and o["advisory_id"] == advisory_id and o["day"] <= day <= o["until"]]
                accepted = max(untils) if untils else None
                overdue = day > fix_by and accepted is None
                rows.append({"deployment_id": deployment_id, "advisory_id": advisory_id,
                             "ecosystem": "plain", "package": package,
                             "version": scan["packages"][package], "via": [package],
                             "opened_day": opened, "fix_by": fix_by, "exploited": exploited,
                             "overdue": overdue, "accepted_until": accepted})
                change = self._last(ops, end, lambda o, d=deployment_id: o["kind"] == "change"
                                    and o["deployment_id"] == d)
                criticality = change["criticality"] if change else DEPLOYMENTS[deployment_id]
                summary["open_exposures"] += 1
                summary["overdue"] += overdue
                summary["exploited_open"] += exploited
                if accepted is None:
                    summary["risk"] += criticality * severity * (10 if exploited else 1) * \
                        (5 if day > fix_by else 1)
        return rows, summary


class TimelineTest(Harness):
    """Random histories: every read of every day, as known at the end of every later day,
    answers what the model works out."""

    def play(self, seed: int, steps: int = 60) -> Model:
        rng, model = random.Random(seed), Model()
        day, number_of = 0, {"advisory": 0}
        for n in range(10):
            self.assertEqual(self.release("alpha", version(n))[0], 201)
            self.assertEqual(self.release("beta", version(n))[0], 201)
            self.assertEqual(self.release("gamma", version(n))[0], 201)
        for step in range(steps):
            if step % 9 == 8:                # caches worked out midway must follow changes
                self.check_reads(model, step, sample=4)
            day += rng.choice((0, 0, 1, 1, 2, 3))
            kind = rng.choice(("scan", "scan", "scan", "late", "late", "advisory", "amend",
                               "withdraw", "flag", "accept", "change"))
            if kind in ("scan", "late"):
                deployment_id = rng.choice(sorted(DEPLOYMENTS))
                packages = {p: version(rng.randrange(10)) for p in PACKAGES
                            if rng.random() < 0.8}
                when = day if kind == "scan" else max(0, day - rng.randint(1, 16))
                status, _ = self.scan(deployment_id, sorted(packages.items()), when)
                if status == 200:
                    model.add({"kind": "scan", "deployment_id": deployment_id,
                               "packages": packages, "day": when})
                else:
                    self.assertEqual(status, 409)
                    self.assertLess(when, day - 14)
            elif kind == "advisory":
                number_of["advisory"] += 1
                advisory_id = f"A{number_of['advisory']}"
                low = rng.randrange(8)
                ranges = [{"introduced": rng.choice((None, version(low))),
                           "fixed": rng.choice((None, version(low + rng.randint(1, 4))))}]
                severity, package = rng.randrange(101), rng.choice(PACKAGES)
                self.assertEqual(self.advisory(advisory_id, package, ranges, severity,
                                               day)[0], 201)
                model.add({"kind": "advisory", "advisory_id": advisory_id, "package": package,
                           "ranges": ranges, "severity": severity, "day": day})
            elif kind in ("amend", "withdraw", "flag") and number_of["advisory"]:
                advisory_id = f"A{rng.randint(1, number_of['advisory'])}"
                if kind == "amend":
                    body = {"day": day}
                    if rng.random() < 0.6:
                        low = rng.randrange(8)
                        body["ranges"] = [{"introduced": version(low),
                                           "fixed": version(low + rng.randint(1, 3))}]
                    if "ranges" not in body or rng.random() < 0.5:
                        body["severity"] = rng.randrange(101)
                    path = f"/advisories/{advisory_id}/amendments"
                elif kind == "withdraw":
                    body, path = {"day": day}, f"/advisories/{advisory_id}/withdrawal"
                else:
                    body = {"day": day}
                    if rng.random() < 0.6:
                        body["since"] = rng.randint(0, day)
                    path = f"/advisories/{advisory_id}/exploited"
                status, _ = self.call("POST", path, "feed", body)
                if status == 200:
                    model.add({"kind": {"amend": "amendment", "withdraw": "withdrawal",
                                        "flag": "exploited"}[kind],
                               "advisory_id": advisory_id, **body})
                else:
                    self.assertEqual(status, 409)
            elif kind == "accept" and number_of["advisory"]:
                open_now = self.exposures("ops", "?limit=500")[1]["exposures"]
                pair = rng.choice(open_now) if open_now and rng.random() < 0.8 else {
                    "deployment_id": rng.choice(sorted(DEPLOYMENTS)),
                    "advisory_id": f"A{rng.randint(1, number_of['advisory'])}"}
                body = {"deployment_id": pair["deployment_id"],
                        "advisory_id": pair["advisory_id"],
                        "until": day + rng.randint(0, 10), "day": day}
                status, _ = self.call("POST", "/acceptances", "ops", body)
                if status == 201:
                    model.add({"kind": "acceptance", **body})
                else:
                    self.assertEqual(status, 409)
            elif kind == "change":
                body = {"criticality": rng.randint(1, 5), "day": day}
                deployment_id = rng.choice(sorted(DEPLOYMENTS))
                status, _ = self.call("POST", f"/deployments/{deployment_id}/changes", "ops",
                                      body)
                self.assertEqual(status, 200)
                model.add({"kind": "change", "deployment_id": deployment_id, **body})
        return model

    def check_reads(self, model: Model, seed: int = 0, sample: int | None = None) -> None:
        """Every day as known now; as known at the end of a later day for a sample. With
        `sample`, that many days as known now and as known later only."""
        rng = random.Random(seed)
        highest = max(op["day"] for op in model.ops)
        reads = [(as_of, None) for as_of in range(highest + 1)]
        if sample is not None:
            reads = rng.sample(reads, min(sample, len(reads)))
        reads += [(as_of, rng.randint(as_of, highest)) for as_of in
                  (rng.randint(max(0, highest - 20), highest) for _ in range(sample or 40))]
        for as_of, known in reads:
            if True:
                query = f"?as_of={as_of}" + ("" if known is None else f"&known={known}")
                rows, summary = model.read(as_of, known)
                status, body = self.exposures("ops", query + "&limit=500")
                self.assertEqual(status, 200)
                self.assertEqual(body["exposures"], rows, query)
                self.assertEqual(self.call("GET", "/summary" + query, "ops")[1], summary, query)
        rows, summary = model.read(highest, None)
        self.assertEqual(self.exposures("ops", "?limit=500")[1]["exposures"], rows)
        self.assertEqual(self.call("GET", "/summary", "ops")[1], summary)

    def test_random_histories(self):
        for seed in range(10):
            with self.subTest(seed=seed):
                if seed:
                    self.tearDown()
                    self.setUp()
                self.check_reads(self.play(seed), seed)

    def test_restart_and_export_keep_every_read(self):
        model = self.play(99)
        self.service.log.close()
        self.service = type(self.service)(self.folder.name)        # a restart
        self.check_reads(model)
        status, text = self.service.handle("GET", "/_test/export", {}, b"")
        self.assertEqual(status, 200)
        self.assertEqual(self.call("POST", "/_test/import", raw=text.encode())[0], 204)
        self.check_reads(model)
        self.assertEqual(self.service.handle("GET", "/_test/export", {}, b"")[1], text)


if __name__ == "__main__":
    unittest.main()
