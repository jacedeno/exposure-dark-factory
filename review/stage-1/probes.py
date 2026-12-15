"""Inspector probes for stage 1, written from spec-stage-1.md and the brief's decisions (D-1..D-18).

    python probes.py URL [--container NAME] [--only P-XXX,P-YYY]

Needs httpx (the buildathon venv has it). With --container, P-DUR hard-kills that container
(docker kill) and starts it again. Every probe resets the service with its own fixture.
Prints one line per check and a summary; exit 1 on any failure.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import copy
import json
import subprocess
import sys
import time
import uuid

import httpx

FEED, SCAN, OPS, T1, T2 = "tok-feed", "tok-scan", "tok-ops", "tok-t1", "tok-t2"
RESET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
        {"deployment_id": "d2", "team_id": "t1", "criticality": 1, "windows": [1]},
        {"deployment_id": "d3", "team_id": "t2", "criticality": 5, "windows": [0, 1, 2, 3, 4, 5, 6]},
    ],
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
}

RESULTS: list[tuple[str, bool, str]] = []
CURRENT = ["?"]


def check(name, ok, detail=""):
    RESULTS.append((f"{CURRENT[0]} {name}", bool(ok), detail))
    print(f"{'PASS' if ok else 'FAIL'} {CURRENT[0]} {name}" + ("" if ok else f"  -- {detail}"),
          flush=True)
    return ok


class Svc:
    def __init__(self, url):
        self.url = url
        self.h = httpx.Client(base_url=url, timeout=10)

    def reconnect(self):
        self.h.close()
        self.h = httpx.Client(base_url=self.url, timeout=10)

    def call(self, method, path, token=None, body=None, key="auto", raw=None, params=None,
             headers=None):
        hd = dict(headers or {})
        if token is not None:
            hd["Authorization"] = f"Bearer {token}"
        if method == "POST" and key is not None and not path.startswith("/_test"):
            hd["Idempotency-Key"] = uuid.uuid4().hex if key == "auto" else key
        content = raw if raw is not None else (None if body is None else json.dumps(body))
        if content is not None:
            hd.setdefault("Content-Type", "application/json")
        r = self.h.request(method, path, content=content, headers=hd, params=params)
        try:
            js = r.json() if r.content else None
        except ValueError:
            js = r.text
        return r.status_code, js

    def post(self, path, token, body, key="auto", **kw):
        return self.call("POST", path, token, body, key, **kw)

    def get(self, path, token=None, **params):
        return self.call("GET", path, token, params=params or None)

    def reset(self, body=None):
        s, js = self.call("POST", "/_test/reset", body=body or RESET)
        assert s == 204, (s, js)


def err(resp, status, code):
    """Whether resp is the error envelope with this status and code."""
    s, js = resp
    return (s == status and isinstance(js, dict) and set(js) == {"error"}
            and isinstance(js["error"], dict) and js["error"].get("code") == code
            and isinstance(js["error"].get("message"), str))


def expect(name, resp, status, code=None):
    ok = err(resp, status, code) if code else resp[0] == status
    return check(name, ok, f"want {status} {code or ''}, got {resp[0]} {str(resp[1])[:200]}")


# ---- fixtures ----------------------------------------------------------------------------

def base_world(svc, day=0):
    """Releases of libz/libq, d1 runs libz 1.0.0 + libq 1.0.0, d3 runs libz 1.1.0."""
    svc.reset()
    for v in ("1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"):
        svc.post("/releases", FEED, {"package": "libz", "version": v, "day": day})
    for v in ("1.0.0", "1.5.0"):
        svc.post("/releases", FEED, {"package": "libq", "version": v, "day": day})


def scan(svc, dep, pkgs, day, key="auto"):
    return svc.post(f"/deployments/{dep}/scans", SCAN,
                    {"day": day, "packages": [{"package": p, "version": v} for p, v in pkgs]},
                    key=key)


def adv(svc, aid, pkg, ranges, sev, day, lik=10, key="auto"):
    return svc.post("/advisories", FEED, {"advisory_id": aid, "package": pkg,
                                         "ranges": [{"introduced": a, "fixed": b}
                                                    for a, b in ranges],
                                         "severity": sev, "likelihood": lik, "day": day}, key=key)


def exposures(svc, token=OPS, **params):
    rows, after = [], None
    while True:
        s, js = svc.get("/exposures", token, limit=500, **params, **({"after": after} if after else {}))
        assert s == 200, (s, js)
        rows += js["exposures"]
        if not js["has_more"]:
            return rows
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"


# ---- probes --------------------------------------------------------------------------------

def p_health(svc):
    s, js = svc.get("/health")
    check("GET /health 200", s == 200, f"{s} {js}")
    check("health body status ok (D-18)", js == {"status": "ok"}, str(js))


def p_auth(svc):
    base_world(svc)
    adv(svc, "A1", "libz", [("1.0.0", "1.2.0")], 50, 0)
    expect("no Authorization -> 401", svc.get("/summary"), 401, "unauthenticated")
    expect("unknown token -> 401", svc.get("/summary", "nope"), 401, "unauthenticated")
    expect("non-Bearer scheme -> 401",
           svc.call("GET", "/summary", headers={"Authorization": f"Basic {OPS}"}), 401,
           "unauthenticated")
    calls = {
        "POST /releases": ("POST", "/releases", {"package": "libz", "version": "9.0.0", "day": 0}, {"feed"}),
        "POST /advisories": ("POST", "/advisories", {"advisory_id": "Z9", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.0.0"}], "severity": 1, "likelihood": 1, "day": 0}, {"feed"}),
        "POST exploited": ("POST", "/advisories/A1/exploited", {"day": 0}, {"feed"}),
        "GET advisory": ("GET", "/advisories/A1", None, {"ops"}),
        "POST scans": ("POST", "/deployments/d1/scans", {"day": 0, "packages": []}, {"scanner"}),
        "POST changes": ("POST", "/deployments/d1/changes", {"day": 0, "criticality": 2}, {"ops"}),
        "GET deployment": ("GET", "/deployments/d1", None, {"ops", "t1"}),
        "GET exposures": ("GET", "/exposures", None, {"ops", "t1", "t2"}),
        "GET summary": ("GET", "/summary", None, {"ops"}),
        "POST tokens": ("POST", "/tokens", {"team_id": "t1", "token": "fresh-x", "day": 0}, {"ops"}),
        "POST plans": ("POST", "/plans", {"day": 0, "slots": 0}, {"ops"}),
    }
    who = {"feed": FEED, "scanner": SCAN, "ops": OPS, "t1": T1, "t2": T2}
    for label, (m, path, body, allowed) in calls.items():
        for caller, tok in who.items():
            if caller in allowed or (label == "GET deployment" and caller == "t2"):
                continue
            r = svc.call(m, path, tok, body)
            expect(f"{caller} {label} -> 403", r, 403, "forbidden")
    # 403 before path ids (D-9)
    expect("feed GET /deployments/unknown -> 403 (before path)", svc.get("/deployments/nope", FEED), 403, "forbidden")
    expect("scanner POST /advisories/unknown/exploited -> 403",
           svc.post("/advisories/nope/exploited", SCAN, {"day": 0}), 403, "forbidden")
    expect("t2 GET other team's deployment -> 404", svc.get("/deployments/d1", T2), 404, "not_found")
    expect("t1 GET unknown deployment -> 404", svc.get("/deployments/nope", T1), 404, "not_found")
    s, js = svc.get("/deployments/d1", T1)
    check("t1 GET own deployment 200", s == 200 and js["deployment"]["deployment_id"] == "d1", f"{s} {js}")
    expect("ops GET unknown advisory -> 404", svc.get("/advisories/nope", OPS), 404, "not_found")
    expect("ops POST changes unknown deployment -> 404",
           svc.post("/deployments/nope/changes", OPS, {"day": 0, "criticality": 2}), 404, "not_found")
    expect("scanner POST scans unknown deployment -> 404",
           svc.post("/deployments/nope/scans", SCAN, {"day": 0, "packages": []}), 404, "not_found")


def p_order(svc):
    base_world(svc)
    expect("unknown token + forbidden path + bad body -> 401",
           svc.post("/deployments/nope/scans", "bad", {"x": 1}, key=None), 401, "unauthenticated")
    expect("forbidden + unknown path id + bad body -> 403",
           svc.post("/deployments/nope/scans", FEED, {"x": 1}, key=None), 403, "forbidden")
    expect("unknown path id + bad body + no key -> 404",
           svc.post("/deployments/nope/scans", SCAN, {"x": 1}, key=None), 404, "not_found")
    k = "order-key-1"
    svc.post("/releases", FEED, {"package": "liba", "version": "1.0.0", "day": 5}, key=k)
    expect("reused key + invalid body -> 422 (body before key)",
           svc.post("/releases", FEED, {"package": "liba", "version": "x", "day": 5}, key=k),
           422, "validation_failed")
    expect("reused key, different body, stale day -> 409 idempotency_key_reuse (key before stale)",
           svc.post("/releases", FEED, {"package": "liba", "version": "1.0.1", "day": 1}, key=k),
           409, "idempotency_key_reuse")
    expect("already released at stale day -> stale_time (stale before state)",
           svc.post("/releases", FEED, {"package": "liba", "version": "1.0.0", "day": 2}), 409, "stale_time")
    expect("unknown team on POST /tokens at stale day -> stale_time (D-2)",
           svc.post("/tokens", OPS, {"team_id": "tz", "token": "q1", "day": 1}), 409, "stale_time")
    expect("scan of unreleased version at stale day -> stale_time (D-2)",
           scan(svc, "d1", [("liba", "7.7.7")], 1), 409, "stale_time")
    expect("valid body, missing Idempotency-Key -> 422",
           svc.post("/releases", FEED, {"package": "liba", "version": "1.0.2", "day": 5}, key=None),
           422, "validation_failed")


def p_day(svc):
    base_world(svc)
    s, _ = svc.post("/releases", FEED, {"package": "libd", "version": "1.0.0", "day": 5})
    check("day 5 accepted", s == 201)
    s, _ = svc.post("/releases", FEED, {"package": "libd", "version": "1.0.1", "day": 5})
    check("equal day accepted (D-11)", s == 201)
    expect("lower day -> 409 stale_time",
           svc.post("/releases", FEED, {"package": "libd", "version": "1.0.2", "day": 4}), 409, "stale_time")
    s, _ = svc.post("/releases", FEED, {"package": "libd", "version": "1.0.2", "day": 5})
    check("stale request changed nothing (same release then 201)", s == 201, str(s))
    expect("refusal at day 8", svc.post("/releases", FEED, {"package": "libd", "version": "1.0.0", "day": 8}),
           409, "already_released")
    s, _ = svc.post("/releases", FEED, {"package": "libd", "version": "1.0.3", "day": 6})
    check("refusal did not raise highest day (day 6 accepted after 409 at 8)", s == 201, str(s))
    s, js = svc.get("/summary", OPS)
    check("summary day is highest accepted (6)", s == 200 and js.get("day") == 6, str(js))
    for bad in (-1, "7", 7.0, True, None):
        expect(f"day {bad!r} -> 422",
               svc.post("/releases", FEED, {"package": "libd", "version": "3.0.0", "day": bad}), 422, "validation_failed")
    expect("missing day -> 422", svc.post("/releases", FEED, {"package": "libd", "version": "3.0.0"}), 422, "validation_failed")
    s, _ = svc.post("/releases", FEED, {"package": "libd", "version": "3.0.0", "day": 10 ** 12})
    check("day has no upper bound (D-5)", s == 201, str(s))


def p_versions(svc):
    svc.reset()
    good = ["0.0.0", "1.2.3", "999999999.999999999.999999999", "10.0.0"]
    bad = ["01.2.0", "1.02.3", "1.2.03", "1.2", "1.2.3.4", "1.2.x", "v1.2.3", "1.2.3 ", " 1.2.3",
           "1234567890.0.0", "", "1.2.-1", "+1.2.3", "1..3", "1.2.3-rc1", "１.2.3", 123, None, [1, 2, 3]]
    for v in good:
        s, js = svc.post("/releases", FEED, {"package": "libv", "version": v, "day": 0})
        check(f"version {v!r} accepted", s == 201 and js == {"release": {"package": "libv", "version": v, "day": 0}}, f"{s} {js}")
    for v in bad:
        expect(f"version {v!r} -> 422", svc.post("/releases", FEED, {"package": "libv", "version": v, "day": 0}), 422, "validation_failed")
    expect("release again -> 409 already_released",
           svc.post("/releases", FEED, {"package": "libv", "version": "1.2.3", "day": 0}), 409, "already_released")
    s, _ = svc.post("/releases", FEED, {"package": "libw", "version": "1.2.3", "day": 0})
    check("same version, other package -> 201", s == 201)
    # numeric comparison: 1.10.0 newer than 1.9.0
    for v in ("1.9.0", "1.10.0", "1.2.0"):
        svc.post("/releases", FEED, {"package": "libn", "version": v, "day": 0})
    adv(svc, "N1", "libn", [("1.9.0", "1.10.0")], 50, 0)
    scan(svc, "d3", [("libn", "1.10.0")], 0)
    check("1.10.0 is outside [1.9.0,1.10.0)", exposures(svc) == [])
    scan(svc, "d3", [("libn", "1.2.0")], 0)
    check("1.2.0 is outside [1.9.0,1.10.0) (numeric, not text)", exposures(svc) == [])
    scan(svc, "d3", [("libn", "1.9.0")], 0)
    rows = exposures(svc)
    check("1.9.0 (== introduced) is inside", [r["advisory_id"] for r in rows] == ["N1"], str(rows))
    s, js = svc.post("/plans", OPS, {"day": 0, "slots": 5})
    check("plan upgrades 1.9.0 to 1.10.0 (numeric order)", s == 201 and js["plan"]["upgrades"] ==
          [{"deployment_id": "d3", "package": "libn", "version": "1.10.0"}], f"{s} {js}")


def p_ranges(svc):
    base_world(svc)
    scan(svc, "d3", [("libz", "1.2.0")], 0)
    cases = {"R1": [(None, "1.3.0")], "R2": [("1.2.0", None)], "R3": [(None, None)],
             "R4": [("1.0.0", "1.2.0")], "R5": [("1.0.0", "1.1.0"), ("1.2.0", "2.0.0")],
             "R6": [("1.2.1", "1.3.0")]}
    for aid, rs in cases.items():
        s, js = adv(svc, aid, "libz", rs, 50, 0)
        check(f"advisory {aid} {rs} 201", s == 201, f"{s} {js}")
    got = sorted(r["advisory_id"] for r in exposures(svc))
    check("inside semantics: null bounds, introduced inclusive, fixed exclusive, any range",
          got == ["R1", "R2", "R3", "R5"], str(got))
    bads = {
        "introduced == fixed": [{"introduced": "1.0.0", "fixed": "1.0.0"}],
        "introduced > fixed": [{"introduced": "1.1.0", "fixed": "1.0.0"}],
        "no ranges": [],
        "11 ranges": [{"introduced": None, "fixed": "1.0.0"}] * 11,
        "extra range field": [{"introduced": None, "fixed": "1.0.0", "x": 1}],
        "missing fixed": [{"introduced": None}],
        "bad version in range": [{"introduced": "1.0", "fixed": None}],
        "range not object": ["1.0.0"],
        "ranges not list": {"introduced": None, "fixed": None},
    }
    for label, rs in bads.items():
        expect(f"ranges {label} -> 422", svc.post("/advisories", FEED, {
            "advisory_id": "BAD", "package": "libz", "ranges": rs, "severity": 1, "likelihood": 1, "day": 0}),
            422, "validation_failed")
    s, _ = svc.post("/advisories", FEED, {"advisory_id": "TEN", "package": "libz",
                                          "ranges": [{"introduced": None, "fixed": "0.0.1"}] * 10,
                                          "severity": 1, "likelihood": 1, "day": 0})
    check("10 ranges accepted", s == 201, str(s))


def p_names(svc):
    svc.reset()
    for name in ("a", "0", "lib-z", "a" * 64, "a-"):
        s, _ = svc.post("/releases", FEED, {"package": name, "version": "1.0.0", "day": 0})
        check(f"package {name[:10]!r}(len {len(name)}) accepted", s == 201, str(s))
    for name in ("Libz", "-lib", "a" * 65, "", "lib_z", "lib.z", "li b", 5):
        expect(f"package {str(name)[:10]!r} -> 422",
               svc.post("/releases", FEED, {"package": name, "version": "1.0.0", "day": 0}), 422, "validation_failed")
    for aid in ("A.1:_-x", "a" * 64, "Z"):
        s, _ = adv(svc, aid, "a", [(None, None)], 1, 0)
        check(f"advisory_id {aid[:10]!r} accepted", s == 201, str(s))
    for aid in ("a b", "a" * 65, "", "a/b", "é", 7):
        expect(f"advisory_id {str(aid)[:10]!r} -> 422", adv(svc, aid, "a", [(None, None)], 1, 0), 422, "validation_failed")


def p_body(svc):
    base_world(svc)
    expect("unknown top-level field -> 422", svc.post("/releases", FEED, {"package": "libz", "version": "7.0.0", "day": 0, "x": 1}), 422, "validation_failed")
    expect("unknown nested field (scan entry) -> 422", svc.post("/deployments/d1/scans", SCAN, {"day": 0, "packages": [{"package": "libz", "version": "1.0.0", "x": 1}]}), 422, "validation_failed")
    expect("malformed JSON -> 422", svc.post("/releases", FEED, None, raw="{bad"), 422, "validation_failed")
    expect("body is a list -> 422", svc.post("/releases", FEED, [1]), 422, "validation_failed")
    expect("empty body -> 422", svc.post("/releases", FEED, None, raw=""), 422, "validation_failed")
    expect("null body -> 422", svc.post("/releases", FEED, None, raw="null"), 422, "validation_failed")
    for f, v in (("severity", 101), ("severity", -1), ("likelihood", 1001), ("likelihood", -1),
                 ("severity", 50.0), ("severity", "50"), ("likelihood", True)):
        body = {"advisory_id": "B1", "package": "libz", "ranges": [{"introduced": None, "fixed": None}],
                "severity": 50, "likelihood": 10, "day": 0, f: v}
        expect(f"advisory {f}={v!r} -> 422", svc.post("/advisories", FEED, body), 422, "validation_failed")
    for v in (0, 100, 1000):
        pass
    s, _ = svc.post("/advisories", FEED, {"advisory_id": "B0", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 0, "likelihood": 0, "day": 0})
    check("severity 0, likelihood 0 accepted", s == 201)
    s, _ = svc.post("/advisories", FEED, {"advisory_id": "B100", "package": "libz", "ranges": [{"introduced": None, "fixed": None}], "severity": 100, "likelihood": 1000, "day": 0})
    check("severity 100, likelihood 1000 accepted", s == 201)
    for slots in (-1, 1001, 1.5, "3", None):
        expect(f"plan slots {slots!r} -> 422", svc.post("/plans", OPS, {"day": 0, "slots": slots}), 422, "validation_failed")
    expect("plan missing slots -> 422", svc.post("/plans", OPS, {"day": 0}), 422, "validation_failed")
    expect("plan extra field -> 422", svc.post("/plans", OPS, {"day": 0, "slots": 1, "x": 0}), 422, "validation_failed")
    for label, body in (("only day", {"day": 0}), ("criticality 0", {"day": 0, "criticality": 0}),
                        ("criticality 6", {"day": 0, "criticality": 6}),
                        ("windows []", {"day": 0, "windows": []}),
                        ("windows [7]", {"day": 0, "windows": [7]}),
                        ("windows [1,1]", {"day": 0, "windows": [1, 1]}),
                        ("windows [-1]", {"day": 0, "windows": [-1]}),
                        ("windows not list", {"day": 0, "windows": 3}),
                        ("extra field", {"day": 0, "criticality": 2, "team_id": "t2"})):
        expect(f"change {label} -> 422", svc.post("/deployments/d1/changes", OPS, body), 422, "validation_failed")
    expect("scan packages not list -> 422", svc.post("/deployments/d1/scans", SCAN, {"day": 0, "packages": {}}), 422, "validation_failed")
    expect("scan missing packages -> 422", svc.post("/deployments/d1/scans", SCAN, {"day": 0}), 422, "validation_failed")
    expect("exploited extra field -> 422", svc.post("/advisories/B0/exploited", FEED, {"day": 0, "x": 1}), 422, "validation_failed")


def p_releases_advisories(svc):
    base_world(svc)
    s, js = svc.post("/releases", FEED, {"package": "libr", "version": "1.2.0", "day": 0})
    check("release 201 echo", s == 201 and js == {"release": {"package": "libr", "version": "1.2.0", "day": 0}}, f"{s} {js}")
    s, js = adv(svc, "A1", "nopkg", [("1.0.0", "1.2.0")], 75, 3, lik=120)
    want = {"advisory_id": "A1", "package": "nopkg", "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 120, "published_day": 3, "exploited_day": None}
    check("advisory for unreleased package 201 with full record", s == 201 and js == {"advisory": want}, f"{s} {js}")
    expect("advisory id again -> 409 already_exists", adv(svc, "A1", "libz", [(None, None)], 1, 3), 409, "already_exists")
    s, js = svc.get("/advisories/A1", OPS)
    check("GET advisory returns record", s == 200 and js == {"advisory": want}, f"{s} {js}")
    s, js = svc.post("/advisories/A1/exploited", FEED, {"day": 9})
    check("exploited 200 with exploited_day", s == 200 and js == {"advisory": {**want, "exploited_day": 9}}, f"{s} {js}")
    expect("exploited again -> 409 already_exploited", svc.post("/advisories/A1/exploited", FEED, {"day": 9}), 409, "already_exploited")
    s, js = svc.get("/advisories/A1", OPS)
    check("GET advisory shows exploited_day", js["advisory"]["exploited_day"] == 9, str(js))
    expect("exploited unknown advisory -> 404", svc.post("/advisories/NOPE/exploited", FEED, {"day": 9}), 404, "not_found")


def p_scans_deployments(svc):
    base_world(svc)
    s, js = svc.get("/deployments/d1", OPS)
    check("deployment before scan: packages [], last_scan_day null",
          s == 200 and js == {"deployment": {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                                             "windows": [0, 3], "packages": [], "last_scan_day": None}}, f"{s} {js}")
    s, js = scan(svc, "d1", [("libz", "1.0.0"), ("libq", "1.0.0")], 4)
    want = {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3],
            "packages": [{"package": "libq", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}],
            "last_scan_day": 4}
    check("scan 200 returns record, packages in package order", s == 200 and js == {"deployment": want}, f"{s} {js}")
    expect("scan unreleased version -> 409 unknown_release", scan(svc, "d1", [("libz", "9.9.9")], 5), 409, "unknown_release")
    expect("scan unreleased package -> 409 unknown_release", scan(svc, "d1", [("zzz", "1.0.0")], 5), 409, "unknown_release")
    s, js = svc.get("/deployments/d1", T1)
    check("refused scan changed nothing", js == {"deployment": want}, str(js))
    expect("package listed twice -> 422", scan(svc, "d1", [("libz", "1.0.0"), ("libz", "1.1.0")], 5), 422, "validation_failed")
    s, js = scan(svc, "d1", [("libz", "1.1.0")], 6)
    check("scan replaces everything", js["deployment"]["packages"] == [{"package": "libz", "version": "1.1.0"}], str(js))
    s, js = scan(svc, "d1", [("libz", "1.1.0")], 7)
    check("repeat scan updates last_scan_day (D-12)", js["deployment"]["last_scan_day"] == 7, str(js))
    s, js = scan(svc, "d1", [], 8)
    check("empty scan: runs nothing", js["deployment"]["packages"] == [] and js["deployment"]["last_scan_day"] == 8, str(js))
    s, js = svc.post("/deployments/d1/changes", OPS, {"day": 9, "criticality": 5})
    check("change criticality only", s == 200 and js["deployment"]["criticality"] == 5 and js["deployment"]["windows"] == [0, 3], f"{s} {js}")
    s, js = svc.post("/deployments/d1/changes", OPS, {"day": 9, "windows": [6, 2]})
    check("change windows only", s == 200 and js["deployment"]["criticality"] == 5 and sorted(js["deployment"]["windows"]) == [2, 6], f"{s} {js}")
    s, js = svc.get("/deployments/d1", OPS)
    check("record reflects changes", js["deployment"]["criticality"] == 5 and sorted(js["deployment"]["windows"]) == [2, 6], str(js))


def p_exposures(svc):
    base_world(svc)
    scan(svc, "d1", [("libz", "1.0.0")], 1)
    adv(svc, "A1", "libz", [("1.0.0", "1.2.0")], 75, 2)
    rows = exposures(svc)
    want = {"deployment_id": "d1", "advisory_id": "A1", "package": "libz", "version": "1.0.0",
            "opened_day": 2, "fix_by": 32, "exploited": False, "overdue": False}
    check("opens through publication on the advisory's day", rows == [want], str(rows))
    scan(svc, "d1", [("libz", "1.1.0")], 3)
    rows = exposures(svc)
    check("version move inside range keeps exposure (D-6)", rows == [{**want, "version": "1.1.0"}], str(rows))
    scan(svc, "d1", [("libz", "1.2.0")], 4)
    check("closes when version leaves range", exposures(svc) == [])
    scan(svc, "d1", [("libz", "1.0.0")], 5)
    rows = exposures(svc)
    check("re-exposure is a new exposure opened on scan day", rows == [{**want, "opened_day": 5, "fix_by": 35}], str(rows))
    s, _ = svc.post("/deployments/d1/changes", OPS, {"day": 6, "criticality": 1, "windows": [1]})
    rows = exposures(svc)
    check("change does not move fix_by", rows and rows[0]["fix_by"] == 35, str(rows))
    scan(svc, "d1", [], 7)
    check("removing package closes", exposures(svc) == [])
    s, js = svc.get("/summary", OPS)
    check("summary empty fleet", js == {"day": 7, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}, str(js))
    # fix_by bands
    base_world(svc)
    scan(svc, "d3", [("libz", "1.0.0")], 10)
    bands = {"S100": (100, 17), "S90": (90, 17), "S89": (89, 40), "S70": (70, 40), "S69": (69, 100),
             "S40": (40, 100), "S39": (39, 190), "S00": (0, 190)}
    for aid, (sev, _) in bands.items():
        adv(svc, aid, "libz", [(None, "2.0.0")], sev, 10)
    rows = {r["advisory_id"]: r["fix_by"] for r in exposures(svc)}
    check("fix_by bands 7/30/90/180 at 90/70/40 boundaries", rows == {a: f for a, (_, f) in bands.items()}, str(rows))
    # flags and summary
    svc.post("/advisories/S90/exploited", FEED, {"day": 12})
    svc.post("/releases", FEED, {"package": "libx", "version": "1.0.0", "day": 20})
    rows = {r["advisory_id"]: r for r in exposures(svc)}
    check("exploited flag", rows["S90"]["exploited"] and not rows["S89"]["exploited"], str(rows["S90"]))
    check("overdue when highest day > fix_by (20 > 17)", rows["S100"]["overdue"] and rows["S90"]["overdue"] and not rows["S89"]["overdue"], str(rows["S100"]))
    s, js = svc.get("/summary", OPS)
    # d3 crit 5: S100 5*100*5=2500, S90 5*90*10*5=22500, S89 445, S70 350, S69 345, S40 200, S39 195, S00 0
    check("summary counts and risk", js == {"day": 20, "open_exposures": 8, "overdue": 2, "exploited_open": 1,
                                             "risk": 2500 + 22500 + 445 + 350 + 345 + 200 + 195}, str(js))
    svc.post("/deployments/d3/changes", OPS, {"day": 20, "criticality": 2})
    s, js = svc.get("/summary", OPS)
    check("risk uses criticality in effect", js["risk"] == 2 * (100 * 5 + 90 * 50 + 89 + 70 + 69 + 40 + 39), str(js))
    s, js = svc.post("/releases", FEED, {"package": "libx", "version": "1.0.1", "day": 17})
    rows = {r["advisory_id"]: r for r in exposures(svc)}
    check("overdue uses the highest day (stale request does not lower it)", rows["S100"]["overdue"], str(rows["S100"]))


def p_paging(svc):
    base_world(svc)
    scan(svc, "d1", [("libz", "1.0.0")], 0)
    scan(svc, "d2", [("libz", "1.0.0")], 0)
    scan(svc, "d3", [("libz", "1.0.0")], 0)
    ids = ["A1", "A10", "A2", "A9", "B", "a"]
    for aid in ids:
        adv(svc, aid, "libz", [(None, "1.1.0")], 50, 0)
    s, js = svc.get("/exposures", OPS)
    order = [(r["deployment_id"], r["advisory_id"]) for r in js["exposures"]]
    want = [(d, a) for d in ("d1", "d2", "d3") for a in sorted(ids)]
    check("ordered by deployment_id then advisory_id (string order)", order == want and js["has_more"] is False, str(order))
    s, js = svc.get("/exposures", OPS, limit=5)
    check("limit=5 page and has_more", [(r["deployment_id"], r["advisory_id"]) for r in js["exposures"]] == want[:5] and js["has_more"] is True, str(js)[:200])
    s, js = svc.get("/exposures", OPS, limit=5, after="d1/A9")
    check("after continues strictly after", [(r["deployment_id"], r["advisory_id"]) for r in js["exposures"]] == want[4:9], str(js)[:200])
    s, js = svc.get("/exposures", OPS, after="d3/a")
    check("after last row: empty, has_more false", js == {"exposures": [], "has_more": False}, str(js))
    s, js = svc.get("/exposures", OPS, after="d1/zzz")
    check("after with non-existing ids works (D-8)", [(r["deployment_id"], r["advisory_id"]) for r in js["exposures"]] == want[6:], str(js)[:200])
    s, js = svc.get("/exposures", OPS, limit=18)
    check("exact-size page has_more false", len(js["exposures"]) == 18 and js["has_more"] is False, str(js)[:100])
    s, js = svc.get("/exposures", OPS, limit=17)
    check("one short page has_more true", js["has_more"] is True)
    s, js = svc.get("/exposures", OPS, deployment_id="d2")
    check("deployment_id filter", {r["deployment_id"] for r in js["exposures"]} == {"d2"} and len(js["exposures"]) == 6, str(js)[:200])
    s, js = svc.get("/exposures", T2)
    check("team sees only its deployments", {r["deployment_id"] for r in js["exposures"]} == {"d3"}, str(js)[:200])
    s, js = svc.get("/exposures", T1)
    check("team t1 sees d1, d2", {r["deployment_id"] for r in js["exposures"]} == {"d1", "d2"}, str(js)[:200])
    expect("team filter other team's deployment -> 404", svc.get("/exposures", T1, deployment_id="d3"), 404, "not_found")
    expect("unknown deployment filter -> 404", svc.get("/exposures", OPS, deployment_id="dx"), 404, "not_found")
    for lim in ("0", "501", "abc", "1.0", "", "-1"):
        expect(f"limit {lim!r} -> 422", svc.get("/exposures", OPS, limit=lim), 422, "validation_failed")
    s, js = svc.get("/exposures", OPS, limit="500")
    check("limit 500 accepted", s == 200)
    s, js = svc.get("/exposures", OPS, limit="1")
    check("limit 1 accepted", s == 200 and len(js["exposures"]) == 1)
    for aft in ("d1", "d1/A1/x", "d1 /A1", "/A1", "d1/", "", "d1/A 1"):
        expect(f"after {aft!r} -> 422", svc.get("/exposures", OPS, after=aft), 422, "validation_failed")
    s, js = svc.get("/exposures", OPS, foo="bar")
    check("unknown query parameter ignored (D-8)", s == 200, str(s))
    s, js = svc.get("/exposures", OPS)
    check("default limit 100 (18 rows, has_more false)", len(js["exposures"]) == 18 and js["has_more"] is False)


def p_tokens(svc):
    base_world(svc)
    feed_key = "feed-key-before-rotation"
    first = svc.post("/releases", FEED, {"package": "libt", "version": "1.0.0", "day": 1}, key=feed_key)
    s, js = svc.post("/tokens", OPS, {"role": "feed", "token": "feed-2", "day": 2})
    check("new feed token 200 {role, day}, no token echoed", s == 200 and js == {"token": {"role": "feed", "day": 2}}, f"{s} {js}")
    expect("old feed token -> 401", svc.post("/releases", FEED, {"package": "libt", "version": "1.0.1", "day": 2}), 401, "unauthenticated")
    s, _ = svc.post("/releases", "feed-2", {"package": "libt", "version": "1.0.1", "day": 2})
    check("new feed token acts as feed", s == 201)
    again = svc.post("/releases", "feed-2", {"package": "libt", "version": "1.0.0", "day": 1}, key=feed_key)
    check("keys kept across new token: replay of first response (§12)", again == first, f"{again} vs {first}")
    s, js = svc.post("/tokens", OPS, {"team_id": "t1", "token": "t1-2", "day": 2})
    check("new team token 200 {team_id, day}", s == 200 and js == {"token": {"team_id": "t1", "day": 2}}, f"{s} {js}")
    expect("old team token -> 401", svc.get("/deployments/d1", T1), 401, "unauthenticated")
    s, _ = svc.get("/deployments/d1", "t1-2")
    check("new team token reads own deployment", s == 200)
    s, js = svc.post("/tokens", OPS, {"role": "scanner", "token": "scan-2", "day": 2})
    check("new scanner token", s == 200 and js == {"token": {"role": "scanner", "day": 2}}, f"{s} {js}")
    for label, tok in (("current ops token", OPS), ("current team token", T2), ("retired feed token", FEED),
                       ("current feed token", "feed-2"), ("retired team token", T1)):
        expect(f"token_taken: {label}", svc.post("/tokens", OPS, {"team_id": "t2", "token": tok, "day": 2}), 409, "token_taken")
    expect("unknown team -> 404", svc.post("/tokens", OPS, {"team_id": "t9", "token": "zz-1", "day": 2}), 404, "not_found")
    for label, body in (("role ops", {"role": "ops", "token": "zz-2", "day": 2}),
                        ("role team", {"role": "team", "token": "zz-2", "day": 2}),
                        ("both role and team_id", {"role": "feed", "team_id": "t1", "token": "zz-2", "day": 2}),
                        ("neither", {"token": "zz-2", "day": 2}),
                        ("empty token", {"role": "feed", "token": "", "day": 2}),
                        ("token not string", {"role": "feed", "token": 5, "day": 2}),
                        ("extra field", {"role": "feed", "token": "zz-2", "day": 2, "x": 1}),
                        ("missing day", {"role": "feed", "token": "zz-2"}),
                        ("missing token", {"role": "feed", "day": 2})):
        expect(f"tokens {label} -> 422", svc.post("/tokens", OPS, body), 422, "validation_failed")
    s, js = svc.get("/summary", OPS)
    check("ops unaffected", s == 200)


def p_idempotency(svc):
    base_world(svc)
    paths = {"/releases": (FEED, {"package": "libi", "version": "1.0.0", "day": 0}),
             "/advisories": (FEED, {"advisory_id": "I1", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 1, "day": 0}),
             "/advisories/I1/exploited": (FEED, {"day": 0}),
             "/deployments/d1/scans": (SCAN, {"day": 0, "packages": []}),
             "/deployments/d1/changes": (OPS, {"day": 0, "criticality": 2}),
             "/tokens": (OPS, {"role": "feed", "token": "never-1", "day": 0}),
             "/plans": (OPS, {"day": 0, "slots": 1})}
    svc.post("/advisories", FEED, paths["/advisories"][1])
    for p, (tok, body) in paths.items():
        expect(f"{p} missing key -> 422", svc.post(p, tok, body, key=None), 422, "validation_failed")
        expect(f"{p} empty key -> 422", svc.post(p, tok, body, key=""), 422, "validation_failed")
        expect(f"{p} 201-char key -> 422", svc.post(p, tok, body, key="k" * 201), 422, "validation_failed")
    s, _ = svc.post("/releases", FEED, {"package": "libi", "version": "2.0.0", "day": 0}, key="k" * 200)
    check("200-char key accepted", s == 201, str(s))
    s, _ = svc.post("/releases", FEED, {"package": "libi", "version": "2.0.1", "day": 0}, key="x")
    check("1-char key accepted", s == 201, str(s))
    # replay of success: no second effect
    scan(svc, "d3", [("libz", "1.0.0")], 1)
    first = svc.post("/plans", OPS, {"day": 1, "slots": 3}, key="plan-1")
    again = svc.post("/plans", OPS, {"day": 1, "slots": 3}, key="plan-1")
    check("plan replay returns first response, not already_planned", first == again and first[0] == 201, f"{first} {again}")
    reordered = svc.post("/plans", OPS, None, key="plan-1", raw='{ "slots" : 3 , "day":1 }')
    check("same parsed body, other key order/whitespace -> replay (D-4)", reordered == first, str(reordered))
    expect("same key, different body -> 409 idempotency_key_reuse",
           svc.post("/plans", OPS, {"day": 1, "slots": 4}, key="plan-1"), 409, "idempotency_key_reuse")
    s, js = svc.post("/deployments/d1/changes", OPS, {"day": 1, "criticality": 4}, key="plan-1")
    check("same key, different path (valid body) -> 409 idempotency_key_reuse",
          err((s, js), 409, "idempotency_key_reuse"), f"{s} {js}")
    s, js = svc.get("/deployments/d1", OPS)
    check("key reuse changed nothing", js["deployment"]["criticality"] != 4, str(js))
    # refusal replayed, state still unchanged
    r1 = scan(svc, "d2", [("libz", "5.5.5")], 1, key="scan-refused")
    svc.post("/releases", FEED, {"package": "libz", "version": "5.5.5", "day": 1})
    r2 = scan(svc, "d2", [("libz", "5.5.5")], 1, key="scan-refused")
    check("refusal is replayed even after it would now succeed", err(r1, 409, "unknown_release") and r1 == r2, f"{r1} {r2}")
    s, js = svc.get("/deployments/d2", OPS)
    check("replayed refusal changed nothing", js["deployment"]["packages"] == [], str(js))
    svc.post("/releases", FEED, {"package": "libz", "version": "5.5.6", "day": 5})
    r1 = svc.post("/releases", FEED, {"package": "libz", "version": "5.5.7", "day": 2}, key="stale-1")
    r2 = svc.post("/releases", FEED, {"package": "libz", "version": "5.5.7", "day": 2}, key="stale-1")
    check("stale_time refusal recorded and replayed (D-3)", err(r1, 409, "stale_time") and r1 == r2, f"{r1} {r2}")
    # repeat recognised before stale_time
    early = svc.post("/releases", FEED, {"package": "libz", "version": "6.0.0", "day": 5}, key="early")
    svc.post("/releases", FEED, {"package": "libz", "version": "6.0.1", "day": 9})
    late = svc.post("/releases", FEED, {"package": "libz", "version": "6.0.0", "day": 5}, key="early")
    check("retry of an earlier request after day moved on -> first response", early == late and early[0] == 201, f"{early} {late}")
    # 422 / 403 / 404 are not recorded (D-3)
    expect("invalid body with key K", svc.post("/releases", FEED, {"package": "libz", "version": "bad", "day": 9}, key="K-unrec"), 422, "validation_failed")
    s, _ = svc.post("/releases", FEED, {"package": "libz", "version": "7.0.0", "day": 9}, key="K-unrec")
    check("422 not recorded: same key then valid body -> 201", s == 201, str(s))
    expect("forbidden with key K2", svc.post("/plans", FEED, {"day": 9, "slots": 0}, key="K2-unrec"), 403, "forbidden")
    s, _ = svc.post("/releases", FEED, {"package": "libz", "version": "7.0.1", "day": 9}, key="K2-unrec")
    check("403 not recorded", s == 201, str(s))
    expect("unknown path with key K3", svc.post("/advisories/NOPE/exploited", FEED, {"day": 9}, key="K3-unrec"), 404, "not_found")
    s, _ = svc.post("/releases", FEED, {"package": "libz", "version": "7.0.2", "day": 9}, key="K3-unrec")
    check("404 (path) not recorded", s == 201, str(s))
    # caller scope
    s1, _ = svc.post("/releases", FEED, {"package": "libz", "version": "8.0.0", "day": 9}, key="shared")
    s2, _ = svc.post("/deployments/d1/changes", OPS, {"day": 9, "criticality": 2}, key="shared")
    s3, _ = scan(svc, "d1", [], 9, key="shared")
    check("same key by three callers: independent (caller scope)", (s1, s2, s3) == (201, 200, 200), f"{s1} {s2} {s3}")
    # 1 vs 1.0 differ (D-4): body with 1.0 is invalid anyway; check true vs 1 is a different body
    r = svc.post("/releases", FEED, {"package": "libz", "version": "8.0.0", "day": 9.0}, key="shared")
    check("same key, body with 9.0 vs 9 -> not a replay", r[0] in (409, 422) and r[0] != 201, str(r))


def policy_world(svc, slots, change_d2=True):
    """The §14 scenario: expected plan computed by hand in the ledger (R-31)."""
    base_world(svc)
    scan(svc, "d1", [("libz", "1.0.0"), ("libq", "1.0.0")], 1)
    scan(svc, "d2", [("libz", "1.0.0")], 1)
    scan(svc, "d3", [("libz", "1.1.0")], 1)
    adv(svc, "A9", "libz", [("1.0.0", "1.2.0")], 50, 2)
    adv(svc, "A2", "libz", [(None, "1.3.0")], 50, 2)
    adv(svc, "A10", "libz", [("1.0.0", "1.1.0")], 50, 2)
    adv(svc, "B1", "libq", [("1.0.0", "1.5.0")], 30, 2)
    adv(svc, "NF", "libq", [(None, None)], 100, 2)        # never closable: no candidate
    svc.post("/advisories/B1/exploited", FEED, {"day": 3})
    if change_d2:
        svc.post("/deployments/d2/changes", OPS, {"day": 7, "windows": [0]})
    return svc.post("/plans", OPS, {"day": 7, "slots": slots})


def rule_violations(plan, slots, day, windows, running, releases, advisories):
    """Rules 3 and 4 of §1 for `plan` against the probe's own model of what the service was told.
    windows: dep -> list; running: dep -> {pkg: version text}; releases: pkg -> set of texts;
    advisories: aid -> (pkg, [(introduced, fixed)]) with version texts or None."""
    def v(t):
        return tuple(int(x) for x in t.split("."))

    def inside(t, ranges):
        return any((a is None or v(t) >= v(a)) and (b is None or v(t) < v(b)) for a, b in ranges)

    bad, done = [], set()
    ups = plan.get("upgrades") if isinstance(plan, dict) else None
    if plan.get("day") != day or plan.get("slots") != slots or not isinstance(ups, list):
        return [f"plan does not echo day/slots or has no upgrades list: {plan}"]
    if len(ups) > slots:
        bad.append(f"{len(ups)} upgrades > {slots} slots")
    for u in ups:
        d, pkg, ver = u.get("deployment_id"), u.get("package"), u.get("version")
        if d not in windows or day % 7 not in windows[d]:
            bad.append(f"{d} not windowed on day {day}")
            continue
        if pkg not in running.get(d, {}):
            bad.append(f"{d} does not run {pkg}")
            continue
        if ver not in releases.get(pkg, ()) or not v(ver) > v(running[d][pkg]):
            bad.append(f"{d} {pkg} {ver} not a released version newer than {running[d][pkg]}")
        if (d, pkg) in done:
            bad.append(f"{d} {pkg} upgraded twice")
        done.add((d, pkg))
    if len(ups) < slots:
        for aid, (pkg, ranges) in advisories.items():
            for d, pkgs in running.items():
                if pkg not in pkgs or day % 7 not in windows[d] or (d, pkg) in done:
                    continue
                if not inside(pkgs[pkg], ranges):
                    continue
                closers = [r for r in releases.get(pkg, ()) if v(r) > v(pkgs[pkg]) and not inside(r, ranges)]
                if closers:
                    bad.append(f"rule 4: {len(ups)} of {slots} used while {d} {pkg} -> {min(closers, key=v)} closes {aid}")
    return bad


def policy_model(change_d2=True):
    windows = {"d1": [0, 3], "d2": [0] if change_d2 else [1], "d3": list(range(7))}
    running = {"d1": {"libz": "1.0.0", "libq": "1.0.0"}, "d2": {"libz": "1.0.0"}, "d3": {"libz": "1.1.0"}}
    releases = {"libz": {"1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"}, "libq": {"1.0.0", "1.5.0"}}
    advisories = {"A9": ("libz", [("1.0.0", "1.2.0")]), "A2": ("libz", [(None, "1.3.0")]),
                  "A10": ("libz", [("1.0.0", "1.1.0")]), "B1": ("libq", [("1.0.0", "1.5.0")]),
                  "NF": ("libq", [(None, None)])}
    return windows, running, releases, advisories


def p_plans(svc):
    """Plan behaviour every planner must have (rules 1, 3, 4; §10). Policy-agnostic."""
    for slots, change, want_n in ((10, True, 4), (3, True, 3), (2, True, 2), (10, False, 3), (1, False, 1)):
        s, js = policy_world(svc, slots, change_d2=change)
        bad = rule_violations(js.get("plan", {}) if isinstance(js, dict) else {}, slots, 7, *policy_model(change))
        check(f"rules 3/4 hold, slots {slots}, d2 windowed {change}", s == 201 and not bad, f"{s} {bad} {js}")
        check(f"slots {slots}: {want_n} upgrades (rule 4 fills while closers remain)", s == 201 and len(js["plan"]["upgrades"]) == want_n, str(js))
    s, js = policy_world(svc, 10)
    before = exposures(svc)
    s2, dep = svc.get("/deployments/d1", OPS)
    check("plan changes nothing a deployment runs", dep["deployment"]["packages"] ==
          [{"package": "libq", "version": "1.0.0"}, {"package": "libz", "version": "1.0.0"}], str(dep))
    check("plan leaves exposures open", len(before) == 10, str(len(before)))
    expect("second plan same day -> 409 already_planned", svc.post("/plans", OPS, {"day": 7, "slots": 1}), 409, "already_planned")
    expect("plan for stale day -> 409 stale_time", svc.post("/plans", OPS, {"day": 6, "slots": 1}), 409, "stale_time")
    s, js = svc.post("/plans", OPS, {"day": 8, "slots": 0})
    check("slots 0 -> empty plan", s == 201 and js == {"plan": {"day": 8, "slots": 0, "upgrades": []}}, f"{s} {js}")
    base_world(svc)
    scan(svc, "d3", [("libz", "2.0.0")], 0)
    adv(svc, "F1", "libz", [("2.0.0", "2.0.1")], 95, 0)
    s, js = svc.post("/plans", OPS, {"day": 0, "slots": 5})
    bad = rule_violations(js["plan"], 5, 0, {"d1": [0, 3], "d2": [1], "d3": list(range(7))},
                          {"d3": {"libz": "2.0.0"}}, {"libz": {"1.0.0", "1.1.0", "1.2.0", "1.3.0", "2.0.0"}},
                          {"F1": ("libz", [("2.0.0", "2.0.1")])})
    check("no released closer: rules hold (may use spare slots, never older/unreleased)", s == 201 and not bad, f"{bad} {js}")
    svc.post("/releases", FEED, {"package": "libz", "version": "2.0.1", "day": 1})
    s, js = svc.post("/plans", OPS, {"day": 1, "slots": 5})
    check("closer released next day -> planned", js["plan"]["upgrades"] == [{"deployment_id": "d3", "package": "libz", "version": "2.0.1"}], f"{s} {js}")


def p_plan14(svc):
    """§14 exactly: applies to the correctness delivery (WO-5) and the inspector's baseline only."""
    full = [{"deployment_id": "d1", "package": "libq", "version": "1.5.0"},
            {"deployment_id": "d3", "package": "libz", "version": "1.3.0"},
            {"deployment_id": "d1", "package": "libz", "version": "1.1.0"},
            {"deployment_id": "d2", "package": "libz", "version": "1.1.0"}]
    s, js = policy_world(svc, 10)
    check("§14 plan, 10 slots: exploited first, string tie-breaks, oldest closer, one per pair, change applies on its day",
          s == 201 and js == {"plan": {"day": 7, "slots": 10, "upgrades": full}}, f"{s} {js}")
    s, js = policy_world(svc, 3)
    check("§14 plan, 3 slots: first three", s == 201 and js["plan"]["upgrades"] == full[:3], f"{s} {js}")
    s, js = policy_world(svc, 10, change_d2=False)
    check("§14 deployment outside its windows gets nothing", s == 201 and js["plan"]["upgrades"] == full[:3], f"{s} {js}")
    base_world(svc)
    for v in ("1.0.0", "2.0.0"):
        svc.post("/releases", FEED, {"package": "libo", "version": v, "day": 0})
    scan(svc, "d1", [("libo", "1.0.0")], 2)
    adv(svc, "Z1", "libo", [(None, "2.0.0")], 90, 2)            # fix_by 9; d1 crit 3: 270, x5 on day 14 = 1350
    scan(svc, "d3", [("libz", "1.0.0")], 13)
    adv(svc, "Z2", "libz", [(None, "1.1.0")], 100, 13)          # d3 crit 5: 500, not overdue
    s, js = svc.post("/plans", OPS, {"day": 14, "slots": 1})
    check("§14 overdue x5 ranks d1 (1350) above d3 (500)", s == 201 and js["plan"]["upgrades"] ==
          [{"deployment_id": "d1", "package": "libo", "version": "2.0.0"}], f"{s} {js}")
    base_world(svc)
    scan(svc, "d3", [("libz", "2.0.0")], 0)
    adv(svc, "F1", "libz", [("2.0.0", "2.0.1")], 95, 0)
    s, js = svc.post("/plans", OPS, {"day": 0, "slots": 5})
    check("§14 no released closer -> empty plan", s == 201 and js["plan"]["upgrades"] == [], f"{s} {js}")


def p_rules(svc):
    """Randomised quarters checked against the probe's own model: rules 3 and 4 on every plan,
    exposures as told, and plan determinism (same state via export/import -> same plan)."""
    import random
    for seed in (11, 22, 33):
        rng = random.Random(seed)
        deps = {f"dep-{i:02}": {"team_id": f"team{i % 3}", "criticality": rng.randint(1, 5),
                                "windows": sorted(rng.sample(range(7), rng.choice((1, 2, 7))))} for i in range(14)}
        reset = {"teams": [{"team_id": f"team{i}", "token": f"rt-{seed}-{i}"} for i in range(3)],
                 "deployments": [{"deployment_id": d, **x} for d, x in deps.items()],
                 "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        svc.reset(reset)
        pkgs = [f"pk{i}" for i in range(6)]
        releases = {p: ["1.0.0"] for p in pkgs}
        for p in pkgs:
            svc.post("/releases", FEED, {"package": p, "version": "1.0.0", "day": 0})
        running = {d: {} for d in deps}
        windows = {d: x["windows"] for d, x in deps.items()}
        advisories, n_adv, plan_up = {}, 0, []
        violations, mismatches, plans = [], [], 0
        for day in range(28):
            for p in pkgs:
                if rng.random() < 0.5:
                    a, b, c = map(int, releases[p][-1].split("."))
                    nxt = rng.choice((f"{a}.{b}.{c + 1}", f"{a}.{b + 1}.0", f"{a + 1}.0.0", f"{a}.{b}.{c + 1}"))
                    releases[p].append(nxt)
                    svc.post("/releases", FEED, {"package": p, "version": nxt, "day": day})
            for _ in range(rng.choice((0, 1, 2))):
                p = rng.choice(pkgs)
                n_adv += 1
                rel = releases[p]
                i = rng.randrange(len(rel))
                intro = None if rng.random() < 0.2 else rel[i]
                if rng.random() < 0.15:
                    fixed = None
                elif i + 1 < len(rel) and rng.random() < 0.7:
                    fixed = rel[rng.randrange(i + 1, len(rel))]
                else:
                    a, b, c = map(int, rel[-1].split("."))
                    fixed = f"{a}.{b}.{c + 1}"          # fix not released yet
                if intro is not None and fixed is not None and not tuple(map(int, intro.split("."))) < tuple(map(int, fixed.split("."))):
                    intro = None
                ranges = [(intro, fixed)]
                aid = f"ADVZ{n_adv:03}"
                advisories[aid] = (p, ranges)
                adv(svc, aid, p, ranges, rng.randint(0, 100), day, lik=rng.randint(0, 1000))
            if rng.random() < 0.2:
                d = rng.choice(list(deps))
                windows[d] = sorted(rng.sample(range(7), rng.choice((1, 2, 7))))
                svc.post(f"/deployments/{d}/changes", OPS, {"day": day, "windows": windows[d]})
            changed = set()
            for u in plan_up:
                running[u["deployment_id"]][u["package"]] = u["version"]
                changed.add(u["deployment_id"])
            for d in deps:
                if rng.random() < (0.6 if day == 0 else 0.1):
                    for p in rng.sample(pkgs, rng.randint(1, 3)):
                        running[d][p] = rng.choice(releases[p])
                    changed.add(d)
            for d in sorted(changed):
                scan(svc, d, sorted(running[d].items()), day)
            slots = rng.choice((0, 1, 2, 3, 5, 8, 40))
            s, doc = svc.get("/_test/export") if day in (9, 20) else (None, None)
            s, js = svc.post("/plans", OPS, {"day": day, "slots": slots})
            plans += 1
            if s != 201:
                violations.append(f"day {day}: plan answered {s} {js}")
                plan_up = []
                continue
            bad = rule_violations(js["plan"], slots, day, windows, running, {p: set(r) for p, r in releases.items()}, advisories)
            violations += [f"seed {seed} day {day}: {b}" for b in bad]
            plan_up = js["plan"]["upgrades"]
            if doc is not None:
                s2, _ = svc.call("POST", "/_test/import", body=doc)
                s3, again = svc.post("/plans", OPS, {"day": day, "slots": slots})
                check(f"seed {seed} day {day}: same state (export/import) gives the same plan", s2 == 204 and (s3, again) == (s, js), f"{s2} {s3} {again} vs {js}")

            def v(t):
                return tuple(int(x) for x in t.split("."))
            want = sorted((d, a) for a, (p, rs) in advisories.items() for d in deps
                          if p in running[d] and any((i is None or v(running[d][p]) >= v(i)) and (f is None or v(running[d][p]) < v(f)) for i, f in rs))
            got = sorted((r["deployment_id"], r["advisory_id"]) for r in exposures(svc))
            if got != want:
                mismatches.append(f"seed {seed} day {day}: {len(got)} listed vs {len(want)} by model")
        check(f"seed {seed}: rules 3 and 4 on {plans} plans", not violations, "; ".join(violations[:4]))
        check(f"seed {seed}: exposures equal the probe's model every day", not mismatches, "; ".join(mismatches[:3]))


def p_reset(svc):
    base_world(svc)
    adv(svc, "KEEP", "libz", [(None, None)], 10, 3)
    bad = []
    r = copy.deepcopy(RESET); r["extra"] = 1; bad.append(("extra field", r))
    r = copy.deepcopy(RESET); del r["ops_token"]; bad.append(("missing ops_token", r))
    r = copy.deepcopy(RESET); r["teams"][1]["token"] = T1; bad.append(("duplicate team token", r))
    r = copy.deepcopy(RESET); r["ops_token"] = FEED; bad.append(("role tokens equal", r))
    r = copy.deepcopy(RESET); r["ops_token"] = ""; bad.append(("empty token", r))
    r = copy.deepcopy(RESET); r["teams"][1]["team_id"] = "t1"; bad.append(("duplicate team id", r))
    r = copy.deepcopy(RESET); r["deployments"][1]["deployment_id"] = "d1"; bad.append(("duplicate deployment id", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["team_id"] = "t9"; bad.append(("unknown team", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["criticality"] = 0; bad.append(("criticality 0", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["criticality"] = 6; bad.append(("criticality 6", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["windows"] = []; bad.append(("windows empty", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["windows"] = [0, 0]; bad.append(("windows duplicate", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["windows"] = [7]; bad.append(("windows 7", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["x"] = 1; bad.append(("deployment extra field", r))
    r = copy.deepcopy(RESET); r["teams"][0]["x"] = 1; bad.append(("team extra field", r))
    r = copy.deepcopy(RESET); r["deployments"][0]["deployment_id"] = "d 1"; bad.append(("bad id", r))
    r = copy.deepcopy(RESET); r["teams"] = {}; bad.append(("teams not list", r))
    for label, body in bad:
        s, js = svc.call("POST", "/_test/reset", body=body)
        check(f"reset {label} -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    s, js = svc.call("POST", "/_test/reset", raw="{nope")
    check("reset malformed -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    s, js = svc.get("/advisories/KEEP", OPS)
    check("invalid resets changed nothing", s == 200, f"{s} {js}")
    s, js = svc.call("POST", "/_test/reset", body={"teams": [], "deployments": [], "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    check("reset with empty lists -> 204", s == 204, f"{s} {js}")
    expect("old tokens gone after reset", svc.get("/summary", OPS), 401, "unauthenticated")
    svc.reset()
    expect("reset clears advisories", svc.get("/advisories/KEEP", OPS), 404, "not_found")
    s, js = svc.get("/summary", OPS)
    check("reset sets day 0, nothing open", js == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}, str(js))
    s, _ = svc.post("/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0})
    check("reset clears releases and stale day", s == 201, str(s))


def snapshot(svc):
    out = {"summary": svc.get("/summary", OPS), "exposures": exposures(svc)}
    for d in ("d1", "d2", "d3"):
        out[d] = svc.get(f"/deployments/{d}", OPS)
    for a in ("A9", "A2", "A10", "B1", "NF"):
        out[a] = svc.get(f"/advisories/{a}", OPS)
    return out


def durable_world(svc):
    """A world with every kind of state, returning the recorded (key, request, answer) list."""
    policy_world(svc, 3)
    recorded = []
    for key, path, tok, body in (
            ("dur-1", "/releases", FEED, {"package": "libz", "version": "3.0.0", "day": 8}),
            ("dur-2", "/tokens", OPS, {"team_id": "t1", "token": "t1-new", "day": 8}),
            ("dur-3", "/deployments/d3/scans", SCAN, {"day": 9, "packages": [{"package": "libz", "version": "1.3.0"}]}),
            ("dur-4", "/releases", FEED, {"package": "libz", "version": "3.0.0", "day": 9}),
            ("dur-5", "/plans", OPS, {"day": 10, "slots": 4})):
        recorded.append((key, path, tok, body, svc.post(path, tok, body, key=key)))
    return recorded


def verify_restored(svc, before, recorded, label):
    after = snapshot(svc)
    for k in before:
        check(f"{label}: {k} same as before", after[k] == before[k], f"{str(after[k])[:150]} vs {str(before[k])[:150]}")
    for key, path, tok, body, answer in recorded:
        again = svc.post(path, tok, body, key=key)
        check(f"{label}: key {key} replays first answer", again == answer, f"{again} vs {answer}")
    expect(f"{label}: highest day kept (stale_time)", svc.post("/releases", FEED, {"package": "libz", "version": "4.0.0", "day": 9}), 409, "stale_time")
    expect(f"{label}: retired team token still 401", svc.get("/deployments/d1", T1), 401, "unauthenticated")
    s, _ = svc.get("/deployments/d1", "t1-new")
    check(f"{label}: new team token still works", s == 200, str(s))
    expect(f"{label}: plan of day 10 still exists", svc.post("/plans", OPS, {"day": 10, "slots": 1}), 409, "already_planned")


def p_durability(svc, container):
    if not container:
        check("skipped (no --container)", True)
        return
    recorded = durable_world(svc)
    before = snapshot(svc)
    subprocess.run(["docker", "kill", container], check=True, capture_output=True)
    subprocess.run(["docker", "start", container], check=True, capture_output=True)
    svc.reconnect()
    started, healthy = time.monotonic(), False
    while time.monotonic() - started < 60:
        try:
            if svc.get("/health")[0] == 200:
                healthy = True
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    check(f"healthy after hard kill within 60 s ({time.monotonic() - started:.1f} s)", healthy)
    verify_restored(svc, before, recorded, "after kill")


def p_transfer(svc):
    recorded = durable_world(svc)
    before = snapshot(svc)
    s, doc = svc.get("/_test/export")
    check("export 200 JSON", s == 200 and doc is not None, str(s))
    svc.reset()
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("import 204", s == 204, f"{s} {js}")
    verify_restored(svc, before, recorded, "after import")
    # tampering
    s, doc = svc.get("/_test/export")
    snap = snapshot(svc)

    def bump(node):
        if isinstance(node, dict):
            for k in sorted(node):
                if bump_into(node, k):
                    return True
        if isinstance(node, list):
            for i in range(len(node)):
                if bump_into(node, i):
                    return True
        return False

    def bump_into(parent, k):
        v = parent[k]
        if type(v) is int:
            parent[k] = v + 1
            return True
        return bump(v)

    tampered = copy.deepcopy(doc)
    changed = bump(tampered)
    s, js = svc.call("POST", "/_test/import", body=tampered)
    check("tampered export (one integer changed) -> 422", changed and err((s, js), 422, "validation_failed"), f"{changed} {s} {js}")
    for label, body in (("empty object", {}), ("list", []), ("string", "x"), ("foreign", {"teams": [], "deployments": []})):
        s, js = svc.call("POST", "/_test/import", body=body)
        check(f"import {label} -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    s, js = svc.call("POST", "/_test/import", raw="{nope")
    check("import malformed -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    check("failed imports changed nothing", snapshot(svc) == snap)


def p_concurrency(svc):
    base_world(svc)
    for i in range(40):
        svc.post("/releases", FEED, {"package": "libc", "version": f"1.0.{i}", "day": 0})
    for i in range(30):
        adv(svc, f"C{i:02}", "libc", [(None, f"1.0.{i + 5}")], 50, 0)

    def one(i):
        t0 = time.monotonic()
        if i % 3 == 0:
            r = scan(svc, "d3", [("libc", f"1.0.{i % 40}")], 0)
        elif i % 3 == 1:
            r = svc.get("/exposures", OPS)
        else:
            r = svc.get("/summary", OPS)
        return r, time.monotonic() - t0

    with cf.ThreadPoolExecutor(50) as ex:
        out = list(ex.map(one, range(150)))
    slow = max(t for _, t in out)
    check(f"150 requests, 50 in flight: all answered (slowest {slow:.3f} s < 1 s)", all(r[0] == 200 for r, _ in out) and slow < 1.0,
          str([r[0] for r, _ in out if r[0] != 200][:5]))
    for (r, _), i in zip(out, range(150)):
        if i % 3 == 2:
            js = r[1]
            if not (isinstance(js, dict) and js["open_exposures"] >= 0):
                check("summary consistent", False, str(js))
    # consistency: final state equals the last scan applied
    s, js = svc.get("/deployments/d3", OPS)
    v = js["deployment"]["packages"][0]["version"]
    n = int(v.split(".")[2])
    want = sum(1 for i in range(30) if n < i + 5)
    check("after concurrent scans exposures match running version", len(exposures(svc)) == want, f"{v} {want}")


def p_routes(svc):
    """D-19 (deployment_id query checked like a path id, before limit/after) and D-20."""
    base_world(svc)
    expect("D-19 unknown deployment_id + bad limit -> 404 first", svc.get("/exposures", OPS, deployment_id="nope", limit="0"), 404, "not_found")
    expect("D-19 malformed deployment_id -> 404", svc.get("/exposures", OPS, deployment_id="a b"), 404, "not_found")
    expect("D-19 other team's deployment_id + bad after -> 404", svc.get("/exposures", T1, deployment_id="d3", after="x"), 404, "not_found")
    expect("D-19 known deployment_id + bad limit -> 422", svc.get("/exposures", OPS, deployment_id="d1", limit="0"), 422, "validation_failed")
    expect("D-20 unknown path -> 404", svc.get("/nothing-here", OPS), 404, "not_found")
    expect("D-20 GET on POST-only path -> 405", svc.get("/releases", FEED), 405, "method_not_allowed")
    expect("D-20 POST on GET-only path -> 405", svc.post("/summary", OPS, {}), 405, "method_not_allowed")


PROBES = {"P-HEALTH": p_health, "P-AUTH": p_auth, "P-ORDER": p_order, "P-DAY": p_day,
          "P-VER": p_versions, "P-RANGE": p_ranges, "P-NAMES": p_names, "P-BODY": p_body,
          "P-RELADV": p_releases_advisories, "P-SCAN": p_scans_deployments,
          "P-EXP": p_exposures, "P-PAGE": p_paging, "P-TOK": p_tokens, "P-IDEM": p_idempotency,
          "P-PLAN": p_plans, "P-PLAN14": p_plan14, "P-RULES": p_rules, "P-RESET": p_reset, "P-XFER": p_transfer, "P-CONC": p_concurrency,
          "P-ROUTE": p_routes, "P-DUR": None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--container")
    ap.add_argument("--only")
    ap.add_argument("--skip", default="", help="comma list, e.g. P-PLAN14 for WO-6+ deliveries")
    a = ap.parse_args()
    svc = Svc(a.url)
    names = a.only.split(",") if a.only else list(PROBES)
    names = [n for n in names if n not in a.skip.split(",")]
    for name in names:
        CURRENT[0] = name
        try:
            if name == "P-DUR":
                p_durability(svc, a.container)
            else:
                PROBES[name](svc)
        except Exception as e:  # noqa: BLE001
            check("probe crashed", False, f"{type(e).__name__}: {e}"[:300])
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    for name, _, detail in failed:
        print(f"FAILED {name}: {detail}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
