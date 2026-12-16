"""Inspector probes for stage 2, written from spec-stage-2.md, spec-stage-1.md and the brief's
decisions (D-1..D-46).

    python probes.py URL [--container NAME] [--s1-url URL] [--only Q-XXX,P-YYY] [--skip ...]

Run with the buildathon venv's python (httpx). Two sets:

* Q-… stage-2 probes (this file).
* P-… the stage-1 probe set (`review/stage-1/probes.py`), re-run as regression through a client
  that first checks every record naming a package carries `"ecosystem": "plain"` right before
  `"package"` (D-24) and then removes it, so the stage-1 expectations apply unchanged. P-PLAN14
  (the stage-1 §14 policy) is not run.

The version oracle is the inspector's own spec-derived model (`baseline/server.py`, `ver`).
With --container, Q-DUR and P-DUR hard-kill that container and start it again. With --s1-url
(a running frozen stage-1 service), Q-S1IMPORT moves a stage-1 quarter into the service.
"""
from __future__ import annotations

import argparse
import copy
import importlib.util
import json
import os
import random
import subprocess
import sys
import time
import uuid

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S1 = _load("s1probes", os.path.join(HERE, "..", "stage-1", "probes.py"))
MODEL = _load("model2", os.path.join(HERE, "baseline", "server.py"))

FEED, SCAN, OPS, T1, T2 = S1.FEED, S1.SCAN, S1.OPS, S1.T1, S1.T2
RESET = S1.RESET
check, expect, err, CURRENT, RESULTS = S1.check, S1.expect, S1.err, S1.CURRENT, S1.RESULTS
ECOS = ("plain", "wren", "heron", "crane")


def vkey(eco, text):
    return MODEL.ver(eco, text)


def older(eco, a, b):
    return vkey(eco, a) < vkey(eco, b)


def same(eco, a, b):
    return vkey(eco, a) == vkey(eco, b)


def inside(eco, v, ranges):
    k = vkey(eco, v)
    return any((a is None or k >= vkey(eco, a)) and (b is None or k < vkey(eco, b)) for a, b in ranges)


# ---- client -----------------------------------------------------------------------------------

class Svc(S1.Svc):
    pass


class PlainSvc(S1.Svc):
    """For the stage-1 regression set: checks then strips "ecosystem": "plain" (D-24)."""

    def call(self, method, path, token=None, body=None, key="auto", raw=None, params=None,
             headers=None):
        s, js = super().call(method, path, token, body, key, raw, params, headers)
        if path.startswith("/_test"):
            return s, js
        return s, self.strip(js, path)

    def strip(self, node, path):
        if isinstance(node, list):
            return [self.strip(x, path) for x in node]
        if not isinstance(node, dict):
            return node
        if "package" in node and "error" not in node:
            keys = list(node)
            ok = (node.get("ecosystem") == "plain"
                  and keys.index("ecosystem") == keys.index("package") - 1)
            if not ok:
                check(f"D-24 record carries ecosystem plain before package ({path})", False,
                      str(node)[:200])
            node = {k: v for k, v in node.items() if k != "ecosystem"}
        return {k: self.strip(v, path) for k, v in node.items()}


# ---- helpers ----------------------------------------------------------------------------------

def rel(svc, eco, pkg, v, day=0, key="auto"):
    body = {"package": pkg, "version": v, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return svc.post("/releases", FEED, body, key=key)


def scan(svc, dep, pkgs, day, key="auto"):
    """pkgs: [(eco or None, pkg, version)]."""
    entries = []
    for eco, p, v in pkgs:
        e = {"package": p, "version": v}
        if eco is not None:
            e = {"ecosystem": eco, **e}
        entries.append(e)
    return svc.post(f"/deployments/{dep}/scans", SCAN, {"day": day, "packages": entries}, key=key)


def adv(svc, aid, eco, pkg, ranges, sev, day, lik=10, key="auto"):
    body = {"advisory_id": aid, "package": pkg,
            "ranges": [{"introduced": a, "fixed": b} for a, b in ranges],
            "severity": sev, "likelihood": lik, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return svc.post("/advisories", FEED, body, key=key)


def yank(svc, eco, pkg, v, day, key="auto", token=FEED):
    body = {"package": pkg, "version": v, "day": day}
    if eco is not None:
        body["ecosystem"] = eco
    return svc.post("/yanks", token, body, key=key)


def freeze(svc, dep, start, until, day, token=OPS, key="auto"):
    return svc.post("/freezes", token, {"deployment_id": dep, "from": start, "until": until,
                                         "day": day}, key=key)


def exposures(svc, token=OPS, **params):
    return S1.exposures(svc, token, **params)


def plan(svc, day, slots, key="auto"):
    return svc.post("/plans", OPS, {"day": day, "slots": slots}, key=key)


def slots_of(upgrades):
    groups = {(u["ecosystem"], u["package"], vkey(u["ecosystem"], u["version"]))
              for u in upgrades if u["ecosystem"] != "plain"}
    return len(groups) + sum(u["ecosystem"] == "plain" for u in upgrades)


def rule_violations(pl, slots, day, windows, frozen, running, releases, yanked, advisories):
    """Rules 3 and 4 (counted in slots), freezes and yanks, from the probe's own model.
    windows: dep -> list; frozen: dep -> [(from, until)]; running: dep -> {(eco, pkg): text};
    releases: (eco, pkg) -> [texts as released]; yanked: (eco, pkg) -> [texts];
    advisories: aid -> (eco, pkg, [(introduced, fixed)])."""
    bad, done = [], set()
    ups = pl.get("upgrades") if isinstance(pl, dict) else None
    if not isinstance(pl, dict) or pl.get("day") != day or pl.get("slots") != slots \
            or not isinstance(ups, list) or set(pl) != {"day", "slots", "upgrades"}:
        return [f"plan record wrong: {pl}"]

    def usable(d):
        return day % 7 in windows[d] and not any(a <= day <= b for a, b in frozen.get(d, ()))

    def allowed_targets(eco, pkg, cur):
        gone = [vkey(eco, y) for y in yanked.get((eco, pkg), ())]
        return [r for r in releases.get((eco, pkg), ())
                if vkey(eco, r) > vkey(eco, cur) and vkey(eco, r) not in gone]

    for u in ups:
        if not isinstance(u, dict) or list(u) != ["deployment_id", "ecosystem", "package", "version"]:
            bad.append(f"upgrade record wrong: {u}")
            continue
        d, eco, pkg, v = u["deployment_id"], u["ecosystem"], u["package"], u["version"]
        if d not in windows or not usable(d):
            bad.append(f"{d} not windowed or frozen on day {day}")
            continue
        cur = running.get(d, {}).get((eco, pkg))
        if cur is None:
            bad.append(f"{d} does not run {eco} {pkg}")
            continue
        if v not in allowed_targets(eco, pkg, cur):
            bad.append(f"{d} {eco} {pkg} -> {v}: not a released (text as released), unyanked version newer than {cur}")
        if (d, eco, pkg) in done:
            bad.append(f"{d} {eco} {pkg} upgraded twice")
        done.add((d, eco, pkg))
    try:
        used = slots_of(ups)
    except Exception:  # noqa: BLE001
        return bad
    if used > slots:
        bad.append(f"{used} slots used > {slots}")
    if used < slots:
        for aid, (eco, pkg, ranges) in advisories.items():
            for d, pkgs in running.items():
                cur = pkgs.get((eco, pkg))
                if cur is None or not usable(d) or (d, eco, pkg) in done or not inside(eco, cur, ranges):
                    continue
                closers = [r for r in allowed_targets(eco, pkg, cur) if not inside(eco, r, ranges)]
                if closers:
                    bad.append(f"rule 4: {used} of {slots} slots while {d} {eco} {pkg} -> {closers[0]} closes {aid}")
    return bad


# ---- Q-ECO: the ecosystem field and records (R-04..R-07) ----------------------------------------

def q_eco(svc):
    svc.reset()
    s, js = rel(svc, "heron", "libz", "2.0")
    check("heron release 201 record exact, ecosystem before package",
          s == 201 and js == {"release": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}}
          and list(js["release"]) == ["ecosystem", "package", "version", "day"], f"{s} {js}")
    s, js = rel(svc, None, "libz", "1.0.0")
    check("release without ecosystem -> plain in the record",
          s == 201 and js == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 0}}, f"{s} {js}")
    s, js = rel(svc, "wren", "libz", "1.0.0")
    check("same name and version in wren is another package -> 201", s == 201, f"{s} {js}")
    s, js = rel(svc, "crane", "libz", "1.0.0")
    check("same name in crane -> 201", s == 201, f"{s} {js}")
    expect("plain libz 1.0.0 again (explicit plain) -> 409 already_released", rel(svc, "plain", "libz", "1.0.0"), 409, "already_released")
    for bad in (None, "", "Plain", "PLAIN", "npm", 1, ["plain"], {"x": 1}, " plain"):
        body = {"ecosystem": bad, "package": "libq", "version": "1.0.0", "day": 0}
        expect(f"release ecosystem {bad!r} -> 422", svc.post("/releases", FEED, body), 422, "validation_failed")
        b2 = {"advisory_id": "E1", "ecosystem": bad, "package": "libq", "ranges": [{"introduced": None, "fixed": "1.0.0"}],
              "severity": 1, "likelihood": 1, "day": 0}
        expect(f"advisory ecosystem {bad!r} -> 422", svc.post("/advisories", FEED, b2), 422, "validation_failed")
        b3 = {"day": 0, "packages": [{"ecosystem": bad, "package": "libz", "version": "1.0.0"}]}
        expect(f"scan entry ecosystem {bad!r} -> 422", svc.post("/deployments/d1/scans", SCAN, b3), 422, "validation_failed")
        b4 = {"ecosystem": bad, "package": "libz", "version": "1.0.0", "day": 0}
        expect(f"yank ecosystem {bad!r} -> 422", svc.post("/yanks", FEED, b4), 422, "validation_failed")
    # advisory record
    s, js = adv(svc, "W1", "wren", "libz", [("1.0.0", "1.1.0")], 50, 1)
    want = {"advisory_id": "W1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}], "severity": 50, "likelihood": 10,
            "published_day": 1, "exploited_day": None}
    check("advisory 201 record with ecosystem", s == 201 and js == {"advisory": want}
          and list(js["advisory"])[:3] == ["advisory_id", "ecosystem", "package"], f"{s} {js}")
    s, js = adv(svc, "P1", None, "libz", [("1.0.0", "1.1.0")], 50, 1)
    check("advisory without ecosystem -> plain", s == 201 and js["advisory"]["ecosystem"] == "plain", f"{s} {js}")
    s, js = svc.get("/advisories/W1", OPS)
    check("GET advisory carries ecosystem", s == 200 and js == {"advisory": want}, f"{s} {js}")
    s, js = svc.post("/advisories/W1/exploited", FEED, {"day": 1})
    check("exploited answer carries ecosystem", s == 200 and js["advisory"]["ecosystem"] == "wren"
          and js["advisory"]["exploited_day"] == 1, f"{s} {js}")
    # deployment with the same name in several ecosystems, package order (D-26)
    s, js = scan(svc, "d1", [("wren", "libz", "1.0.0"), (None, "libz", "1.0.0"), ("heron", "libz", "2.0"),
                             ("crane", "libz", "1.0.0")], 2)
    pk = js["deployment"]["packages"] if s == 200 else None
    check("scan with libz in four ecosystems -> 200, packages ordered crane, heron, plain, wren",
          pk == [{"ecosystem": "crane", "package": "libz", "version": "1.0.0"},
                 {"ecosystem": "heron", "package": "libz", "version": "2.0"},
                 {"ecosystem": "plain", "package": "libz", "version": "1.0.0"},
                 {"ecosystem": "wren", "package": "libz", "version": "1.0.0"}], f"{s} {js}")
    rel(svc, "plain", "liba", "1.0.0", 2)
    rel(svc, "crane", "libb", "1.0", 2)
    s, js = scan(svc, "d2", [("plain", "liba", "1.0.0"), ("crane", "libb", "1.0")], 2)
    check("order is ecosystem first, then package (crane libb before plain liba)",
          s == 200 and [p["package"] for p in js["deployment"]["packages"]] == ["libb", "liba"], f"{s} {js}")
    expect("scan listing wren libz twice -> 422",
           scan(svc, "d1", [("wren", "libz", "1.0.0"), ("wren", "libz", "1.0.0")], 2), 422, "validation_failed")
    expect("scan listing plain libz implicitly and explicitly -> 422",
           scan(svc, "d1", [(None, "libz", "1.0.0"), ("plain", "libz", "1.0.0")], 2), 422, "validation_failed")
    expect("scan of heron libz 1.0.0 (released only in plain/wren/crane) -> 409 unknown_release",
           scan(svc, "d3", [("heron", "libz", "1.0.0")], 2), 409, "unknown_release")
    # exposures: only the advisory's ecosystem
    rows = exposures(svc)
    keys = sorted((r["deployment_id"], r["advisory_id"]) for r in rows)
    check("wren advisory exposes only the wren package; plain advisory only the plain one",
          keys == [("d1", "P1"), ("d1", "W1")], str(keys))
    row = next((r for r in rows if r["advisory_id"] == "W1"), None)
    check("exposure record exact with ecosystem before package",
          row == {"deployment_id": "d1", "advisory_id": "W1", "ecosystem": "wren", "package": "libz", "version": "1.0.0",
                  "opened_day": 2, "fix_by": 92, "exploited": True, "overdue": False}
          and list(row)[:4] == ["deployment_id", "advisory_id", "ecosystem", "package"], str(row))
    # plan upgrade record
    rel(svc, "wren", "libz", "1.1.0", 3)
    svc.post("/deployments/d1/changes", OPS, {"day": 3, "windows": [3]})
    s, js = plan(svc, 3, 1)
    ups = js["plan"]["upgrades"] if s == 201 else None
    check("plan upgrade carries ecosystem (wren libz -> 1.1.0)",
          ups == [{"deployment_id": "d1", "ecosystem": "wren", "package": "libz", "version": "1.1.0"}], f"{s} {js}")


# ---- Q-PAGE2: GET /exposures?ecosystem= (R-08) -------------------------------------------------

def q_page(svc):
    svc.reset()
    for eco, v in (("plain", "1.0.0"), ("wren", "1.0.0"), ("heron", "1.0"), ("crane", "1.0")):
        rel(svc, eco, "libz", v)
    for d in ("d1", "d2", "d3"):
        scan(svc, d, [("plain", "libz", "1.0.0"), ("wren", "libz", "1.0.0"), ("heron", "libz", "1.0"), ("crane", "libz", "1.0")], 0)
    for eco in ECOS:
        for i in range(2):
            adv(svc, f"{eco[0].upper()}{i}", eco, "libz", [(None, None)], 50, 0)
    allrows = exposures(svc)
    check("24 exposures (3 deployments x 4 ecosystems x 2)", len(allrows) == 24, str(len(allrows)))
    for eco in ECOS:
        s, js = svc.get("/exposures", OPS, ecosystem=eco)
        want = [r for r in allrows if r["ecosystem"] == eco]
        check(f"ecosystem={eco}: exactly that ecosystem's exposures, in order", s == 200 and js["exposures"] == want
              and js["has_more"] is False, f"{s} {str(js)[:200]}")
        s, js = svc.get("/exposures", OPS, ecosystem=eco, limit="2")
        check(f"ecosystem={eco} limit 2: filter before paging, has_more", s == 200 and js["exposures"] == want[:2]
              and js["has_more"] is True, f"{s} {str(js)[:200]}")
        after = f"{want[1]['deployment_id']}/{want[1]['advisory_id']}"
        s, js = svc.get("/exposures", OPS, ecosystem=eco, after=after, limit="3")
        check(f"ecosystem={eco} after: continues within the filtered list", s == 200 and js["exposures"] == want[2:5]
              and js["has_more"] is True, f"{s} {str(js)[:200]}")
    s, js = svc.get("/exposures", T1, ecosystem="heron")
    check("team t1 with ecosystem=heron: only own deployments", s == 200 and
          {r["deployment_id"] for r in js["exposures"]} == {"d1", "d2"} and len(js["exposures"]) == 4, f"{s} {js}")
    s, js = svc.get("/exposures", OPS, ecosystem="crane", deployment_id="d2")
    check("ecosystem with deployment_id", s == 200 and len(js["exposures"]) == 2, f"{s} {js}")
    for bad in ("", "Plain", "x", "plain,wren", " plain"):
        expect(f"ecosystem={bad!r} -> 422", svc.get("/exposures", OPS, ecosystem=bad), 422, "validation_failed")
    expect("unknown deployment_id + bad ecosystem -> 404 first (D-27, D-19)",
           svc.get("/exposures", OPS, deployment_id="nope", ecosystem="x"), 404, "not_found")
    expect("other team's deployment_id + bad ecosystem -> 404", svc.get("/exposures", T1, deployment_id="d3", ecosystem="x"), 404, "not_found")
    expect("ecosystem ok + bad limit -> 422", svc.get("/exposures", OPS, ecosystem="wren", limit="0"), 422, "validation_failed")


# ---- Q-VER: syntax and order per ecosystem (R-09..R-17) ---------------------------------------

GOOD = {
    "plain": ["0.0.0", "1.2.3", "999999999.999999999.999999999"],
    "wren": ["1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-0", "1.0.0-a-b.c", "1.0.0+001",
             "1.0.0+0.0", "1.0.0-x.7.z.92", "1.0.0--", "1.0.0-0a", "1.0.0-999999999", "999999999.0.0"],
    "heron": ["2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1", "1.2.3.4.5", "0!0", "1.0a0", "1.0b9",
              "1.0rc123456789", "1.0.post0", "1.0.dev0", "123456789!1", "1.2.3.4.5.post1"],
    "crane": ["1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "1", "1.000000001", "1~", "1.0-~", "0:1", "1.0-a",
              "1.0-0", "1.0+~.~", "123456789:1", "1.0-1.2+3~4", "000000001", "1a", "1.0-A.b"],
}
BAD = {
    "plain": ["1.0", "1.0.0.0", "01.0.0", "1.00.0", "1.0.0-rc1", " 1.0.0", "1.0.0 ", "1234567890.0.0", "", "1..0",
              "1.0.0+b", "1:1.0.0", "1!1.0.0"],
    "wren": ["1.0", "01.0.0", "1.0.0-", "1.0.0+", "1.0.0-01", "1.0.0-a..b", "1.0.0-a_b", "1.0.0+a+b", "1.0.0-rc.1+",
             "v1.0.0", "1.0.0-a.00", "1234567890.0.0", "1.0.0-1234567890", "1.0.0-rc.1 ", "1.0.0.0", "1.0.0-é", "",
             "1.0.0+b..1", "1.0.0-.a"],
    "heron": ["01.0", "1.01", "1.2.3.4.5.6", "2.0rc", "2.0-rc1", "2.0.post", "2.0a1.post1", "2.0.dev1a1", "v1", "1!",
              "!1", "01!1.0", "1.0RC1", "1.0c1", "1.0.a1", "1.0post1", "1.0dev1", "1.0.rc1", "", "1.", ".1", "1.0 ",
              "1.0a01", "1.0+local", "1234567890", "1.0-1", "1:1.0"],
    "crane": ["a1.0", "", "1.0-", "-1", "1:2:3", "1.0-1-2", "1.1234567890", "1.0-1234567890", "01:1.0", "1.0_1",
              "1.0 ", ":1.0", "1:", "1:a", "1.0/1", "1234567890:1.0", "~1", ".1", "1.0-1:2"],
}
# (older, newer) pairs written from the spec's rules; and pairs that are the same version.
ORDERED = {
    "plain": ["0.0.0", "0.0.1", "0.1.0", "0.9.0", "0.10.0", "1.0.0", "1.9.9", "1.10.0", "10.0.0", "999999999.0.0"],
    "wren": ["1.0.0-A", "1.0.0-Z", "1.0.0-a", "1.0.0-a.a", "1.0.0-a.0", "1.0.0-a.1", "1.0.0-a.2", "1.0.0-a.10",
             "1.0.0-a-b", "1.0.0-b", "1.0.0-rc10", "1.0.0-rc9", "1.0.0-0", "1.0.0-0.a", "1.0.0-1", "1.0.0-2", "1.0.0-10",
             "1.0.0", "1.0.1-rc.1", "1.0.1", "1.1.0", "1.10.0", "2.0.0-0", "2.0.0"],
    "heron": ["1.0.dev0", "1.0.dev1", "1.0a0", "1.0a1", "1.0a10", "1.0b1", "1.0rc0", "1.0rc2", "1.0", "1.0.post0",
              "1.0.post1", "1.0.0.1.dev0", "1.0.0.1", "1.1a1", "1.1", "1.9", "1.10", "2", "3", "1!0", "1!0.0.1", "2!0.dev0"],
    "crane": ["1.0~~", "1.0~", "1.0~a", "1.0", "1.0-1", "1.0-1.1", "1.0-2", "1.0A", "1.0Z", "1.0a", "1.0z", "1.0.",
              "1.0.+", "1.0+", "1.1", "1.1.1", "1.9", "1.10", "9", "10", "1:0", "1:0-0.1", "2:0~"],
}
SAME = {
    "plain": [],
    "wren": [("1.4.0+exp.7", "1.4.0"), ("1.4.0-rc.2+exp.7", "1.4.0-rc.2"), ("1.0.0+a", "1.0.0+b")],
    "heron": [("2.0", "2.0.0"), ("1", "1.0.0.0.0"), ("0!1.0", "1.0"), ("1.0a1", "1.0.0a1"), ("1.0.post1", "1.0.0.post1"),
              ("2.0rc1", "0!2.0.0rc1")],
    "crane": [("1.2", "1.2-0"), ("0:1.2", "1.2"), ("1.02", "1.2"), ("1.2-01", "1.2-1"), ("1.000", "1.0"),
              ("0:1.0-0", "1.0"), ("1.0-00", "1.0")],
}


def long_versions():
    """(eco, 64-character valid version, 65-character otherwise-valid version)."""
    heron64 = "1!" + ".".join(["123456789"] * 5) + ".post12345678"
    heron65 = "1!" + ".".join(["123456789"] * 5) + ".post123456789"
    return [("wren", "1.0.0-" + "a" * 58, "1.0.0-" + "a" * 59), ("wren", "1.0.0+" + "b" * 58, "1.0.0+" + "b" * 59),
            ("heron", heron64, heron65), ("crane", "1" + "a" * 63, "1" + "a" * 64), ("crane", "1:1-" + "0" * 9 + "." * 51, "1:1-" + "0" * 9 + "." * 52)]


def q_versions(svc):
    svc.reset()
    n = 0
    for eco, vs in GOOD.items():
        for v in vs:
            n += 1
            s, js = rel(svc, eco, f"g{n}", v)
            check(f"{eco} {v!r} valid -> 201 kept as written", s == 201 and js["release"]["version"] == v, f"{s} {js}")
    for eco, vs in BAD.items():
        for v in vs + [123, None, ["1.0"]]:
            expect(f"{eco} {v!r} invalid -> 422", rel(svc, eco, "bad", v), 422, "validation_failed")
    for eco, v64, v65 in long_versions():
        assert len(v64) == 64 and len(v65) == 65, (v64, v65)
        n += 1
        s, js = rel(svc, eco, f"g{n}", v64)
        check(f"{eco} 64-character version -> 201", s == 201, f"{s} {js}")
        expect(f"{eco} 65-character version -> 422", rel(svc, eco, f"g{n}x", v65), 422, "validation_failed")
        expect(f"{eco} 65-character range bound -> 422",
               adv(svc, f"L{n}", eco, "libl", [(None, v65)], 50, 0), 422, "validation_failed")
    # order via range validity (introduced must be strictly older than fixed, in the advisory's ecosystem)
    k = 0
    for eco, chain in ORDERED.items():
        for v in chain:
            vkey(eco, v)                        # the oracle accepts it, or the table is wrong
        for i in range(len(chain) - 1):
            a, b = chain[i], chain[i + 1]
            assert older(eco, a, b), (eco, a, b)
            k += 1
            s, js = adv(svc, f"O{k}", eco, "ord", [(a, b)], 10, 0)
            check(f"{eco}: {a} older than {b} (range accepted)", s == 201, f"{s} {js}")
            expect(f"{eco}: {b} not older than {a} (range refused)", adv(svc, f"O{k}r", eco, "ord", [(b, a)], 10, 0), 422, "validation_failed")
        for a, b in SAME.get(eco, ()):
            assert same(eco, a, b), (eco, a, b)
            expect(f"{eco}: {a} same as {b} -> range [{a},{b}) refused", adv(svc, f"S{k}{a}", eco, "ord", [(a, b)], 10, 0), 422, "validation_failed")
    # random pairs judged by the oracle
    rng = random.Random(7)
    for eco, chain in ORDERED.items():
        pool = chain + [x for p in SAME.get(eco, ()) for x in p]
        for _ in range(25):
            a, b = rng.sample(pool, 2)
            k += 1
            s, js = adv(svc, f"R{k}", eco, "ord", [(a, b)], 10, 0)
            want = 201 if older(eco, a, b) else 422
            check(f"{eco}: range [{a},{b}) -> {want}", s == want, f"{s} {js}")
    # a range bound is in the advisory's ecosystem
    expect("plain advisory with heron bound 2.0 -> 422", adv(svc, "X1", None, "libx", [(None, "2.0")], 10, 0), 422, "validation_failed")
    s, js = adv(svc, "X2", "heron", "libx", [(None, "2.0")], 10, 0)
    check("heron advisory with bound 2.0 -> 201", s == 201, f"{s} {js}")
    expect("crane bound in wren advisory -> 422", adv(svc, "X3", "wren", "libx", [("1.0-1", None)], 10, 0), 422, "validation_failed")
    # order seen through exposures (scan inside/outside) and the plan's 'newer'
    svc.reset()
    for v in ("1.0.0-rc.1", "1.0.0-rc.2", "1.0.0", "1.0.1"):
        rel(svc, "wren", "libw", v)
    for v in ("1.0~rc1", "1.0", "1.0-1", "1.0+b1"):
        rel(svc, "crane", "libc", v)
    for v in ("2.0rc1", "2.0", "2.0.post1", "2.1.dev0"):
        rel(svc, "heron", "libh", v)
    adv(svc, "AW", "wren", "libw", [("1.0.0-rc.2", "1.0.0")], 50, 0)
    adv(svc, "AC", "crane", "libc", [("1.0", "1.0+b1")], 50, 0)
    adv(svc, "AH", "heron", "libh", [("2.0", "2.1.dev0")], 50, 0)
    for v, want in (("1.0.0-rc.1", False), ("1.0.0-rc.2", True), ("1.0.0", False), ("1.0.1", False)):
        scan(svc, "d3", [("wren", "libw", v)], 0)
        check(f"wren {v} inside [1.0.0-rc.2, 1.0.0) is {want}", bool(exposures(svc)) == want)
    for v, want in (("1.0~rc1", False), ("1.0", True), ("1.0-1", True), ("1.0+b1", False)):
        scan(svc, "d3", [("crane", "libc", v)], 0)
        check(f"crane {v} inside [1.0, 1.0+b1) is {want}", bool(exposures(svc)) == want)
    for v, want in (("2.0rc1", False), ("2.0", True), ("2.0.post1", True), ("2.1.dev0", False)):
        scan(svc, "d3", [("heron", "libh", v)], 0)
        check(f"heron {v} inside [2.0, 2.1.dev0) is {want}", bool(exposures(svc)) == want)
    scan(svc, "d3", [("heron", "libh", "2.0")], 0)
    s, js = plan(svc, 0, 5)
    check("heron 2.0: plan upgrades to a newer closer (2.1.dev0), never 2.0rc1",
          s == 201 and js["plan"]["upgrades"] == [{"deployment_id": "d3", "ecosystem": "heron", "package": "libh", "version": "2.1.dev0"}], f"{s} {js}")


# ---- Q-SAME: same version, text kept (R-18, R-19) ----------------------------------------------

def q_same(svc):
    svc.reset()
    for eco, a, b in (("heron", "2.0", "2.0.0"), ("heron", "2.0", "0!2.0"), ("crane", "1.2", "1.2-0"), ("crane", "1.2", "0:1.2"),
                      ("crane", "1.2", "1.02"), ("wren", "1.4.0", "1.4.0+b1"), ("wren", "1.5.0+x", "1.5.0+y")):
        rel(svc, eco, "libs", a)
        expect(f"{eco}: {b} after {a} -> 409 already_released", rel(svc, eco, "libs", b), 409, "already_released")
    rel(svc, "heron", "libz", "1.0")
    rel(svc, "heron", "libz", "2.1")
    adv(svc, "H1", "heron", "libz", [("1.0.0", "2.1.0")], 95, 1)      # ranges kept as published
    s, js = svc.get("/advisories/H1", OPS)
    check("ranges kept as published (1.0.0 / 2.1.0)", s == 200 and js["advisory"]["ranges"] == [{"introduced": "1.0.0", "fixed": "2.1.0"}], f"{s} {js}")
    s, js = scan(svc, "d3", [("heron", "libz", "1.0.0.0")], 2)
    check("scan of 1.0.0.0 (released as 1.0) -> 200, kept as the scan wrote it",
          s == 200 and js["deployment"]["packages"] == [{"ecosystem": "heron", "package": "libz", "version": "1.0.0.0"}], f"{s} {js}")
    rows = exposures(svc)
    check("exposure opened, version as scanned", len(rows) == 1 and rows[0]["version"] == "1.0.0.0"
          and rows[0]["opened_day"] == 2 and rows[0]["fix_by"] == 9, str(rows))
    s, js = scan(svc, "d3", [("heron", "libz", "0!1")], 5)
    rows = exposures(svc)
    check("re-spelled scan: version text changes, opened_day and fix_by do not (D-31)",
          len(rows) == 1 and rows[0]["version"] == "0!1" and rows[0]["opened_day"] == 2 and rows[0]["fix_by"] == 9, str(rows))
    s, js = svc.get("/deployments/d3", OPS)
    check("deployment packages as the latest scan wrote them", js["deployment"]["packages"] ==
          [{"ecosystem": "heron", "package": "libz", "version": "0!1"}], str(js))
    s, js = plan(svc, 5, 3)
    check("plan names the release as released (2.1, not 2.1.0)", s == 201 and js["plan"]["upgrades"] ==
          [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "2.1"}], f"{s} {js}")
    s, js = yank(svc, "heron", "libz", "2.1.0.0", 6)
    check("yank of 2.1.0.0 names the release as released (2.1)", s == 200 and js == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.1", "day": 6}}, f"{s} {js}")
    expect("scan of an unreleased version (heron libz 1.1) -> 409 unknown_release", scan(svc, "d1", [("heron", "libz", "1.1")], 6), 409, "unknown_release")
    # crane revision missing == -0, wren build ignored, in scans
    rel(svc, "crane", "libc", "1.0-0", 6)
    s, js = scan(svc, "d1", [("crane", "libc", "0:1.0")], 6)
    check("crane scan 0:1.0 matches release 1.0-0", s == 200, f"{s} {js}")
    rel(svc, "wren", "libw", "1.0.0+b1", 6)
    s, js = scan(svc, "d2", [("wren", "libw", "1.0.0+other")], 6)
    check("wren scan 1.0.0+other matches release 1.0.0+b1", s == 200 and js["deployment"]["packages"][0]["version"] == "1.0.0+other", f"{s} {js}")
    # 'newer' is strictly newer: a same version under another text is not an upgrade
    svc.reset()
    rel(svc, "crane", "libc", "1.0")
    adv(svc, "C1", "crane", "libc", [(None, "1.0-1")], 95, 0)
    scan(svc, "d3", [("crane", "libc", "1.0")], 0)
    s, js = plan(svc, 0, 3)
    check("no newer release -> no upgrade", s == 201 and js["plan"]["upgrades"] == [], f"{s} {js}")


# ---- Q-SLOT: slots (R-20..R-22) -------------------------------------------------------------

SLOT_RESET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [{"deployment_id": f"s{i}", "team_id": "t1" if i < 3 else "t2", "criticality": 1 + i % 5,
                     "windows": [0, 1, 2, 3, 4, 5, 6]} for i in range(6)],
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
}


def slot_world(svc):
    svc.reset(SLOT_RESET)
    for v in ("1.0", "1.5", "2.0", "2.1"):
        rel(svc, "heron", "libz", v)
    for v in ("1.0.0", "2.0.0"):
        rel(svc, "plain", "libz", v)
        rel(svc, "wren", "libq", v)
    for i in range(6):
        scan(svc, f"s{i}", [("heron", "libz", "1.0" if i % 2 else "1.5"), ("plain", "libz", "1.0.0"), ("wren", "libq", "1.0.0")], 0)
    adv(svc, "HZ", "heron", "libz", [(None, "2.0")], 80, 0)
    adv(svc, "PZ", "plain", "libz", [(None, "2.0.0")], 60, 0)
    adv(svc, "WQ", "wren", "libq", [(None, "2.0.0")], 40, 0)
    windows = {f"s{i}": list(range(7)) for i in range(6)}
    running = {f"s{i}": {("heron", "libz"): "1.0" if i % 2 else "1.5", ("plain", "libz"): "1.0.0", ("wren", "libq"): "1.0.0"} for i in range(6)}
    releases = {("heron", "libz"): ["1.0", "1.5", "2.0", "2.1"], ("plain", "libz"): ["1.0.0", "2.0.0"], ("wren", "libq"): ["1.0.0", "2.0.0"]}
    advisories = {"HZ": ("heron", "libz", [(None, "2.0")]), "PZ": ("plain", "libz", [(None, "2.0.0")]),
                  "WQ": ("wren", "libq", [(None, "2.0.0")])}
    return windows, running, releases, advisories


def q_slots(svc):
    for day, slots in ((0, 1), (1, 2), (2, 3), (3, 5), (4, 7), (5, 8), (6, 20), (7, 0)):
        w, r, rl, a = slot_world(svc)
        s, js = plan(svc, day, slots)
        pl = js.get("plan", {}) if isinstance(js, dict) else {}
        bad = rule_violations(pl, slots, day, w, {}, r, rl, {}, a)
        ups = pl.get("upgrades", [])
        check(f"slots {slots}: rules 3/4 counted in slots hold", s == 201 and not bad, f"{s} {bad} {str(js)[:300]}")
        # everything closable needs 6 plain + 1 wren + 1-2 heron slots; with >= 9 every exposure closes
        if slots >= 9:
            check(f"slots {slots}: every exposure gets an upgrade (18 upgrades)", len(ups) == 18, str(len(ups)))
        n_plain = sum(u["ecosystem"] == "plain" for u in ups)
        check(f"slots {slots}: plain upgrades <= slots used", n_plain <= min(slots, 6), str(ups))
    # a non-plain group of 6 deployments in one slot is a valid plan with more upgrades than slots
    w, r, rl, a = slot_world(svc)
    s, js = plan(svc, 0, 2)
    ups = js["plan"]["upgrades"]
    check("rule 4 with 2 slots: no closable exposure left while under 2 slots", not rule_violations(js["plan"], 2, 0, w, {}, r, rl, {}, a), str(js))
    check("slots counted, not upgrades (plan has %d upgrades in %d slots)" % (len(ups), slots_of(ups)), slots_of(ups) <= 2, str(ups))
    # the spec's example: heron libz 2.0 on d1..d3 = 1 slot, heron libz 2.1 on d4 = 2nd, crane libz 2.0 = 3rd
    check("slot count model: spec example takes 3 slots", slots_of([
        {"deployment_id": "d1", "ecosystem": "heron", "package": "libz", "version": "2.0"},
        {"deployment_id": "d2", "ecosystem": "heron", "package": "libz", "version": "2.0"},
        {"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "2.0"},
        {"deployment_id": "d4", "ecosystem": "heron", "package": "libz", "version": "2.1"},
        {"deployment_id": "d5", "ecosystem": "crane", "package": "libz", "version": "2.0"}]) == 3)
    # closing uses the advisory's ecosystem only: a plain advisory on libz is not closed by a heron upgrade
    svc.reset(SLOT_RESET)
    rel(svc, "plain", "libz", "1.0.0")
    rel(svc, "heron", "libz", "1.0")
    rel(svc, "heron", "libz", "2.0")
    scan(svc, "s0", [("plain", "libz", "1.0.0"), ("heron", "libz", "1.0")], 0)
    adv(svc, "PZ", "plain", "libz", [(None, None)], 90, 0)
    s, js = plan(svc, 0, 3)
    bad = rule_violations(js.get("plan", {}), 3, 0, {"s0": list(range(7))}, {}, {"s0": {("plain", "libz"): "1.0.0", ("heron", "libz"): "1.0"}},
                          {("plain", "libz"): ["1.0.0"], ("heron", "libz"): ["1.0", "2.0"]}, {}, {"PZ": ("plain", "libz", [(None, None)])})
    check("a plain exposure with no plain closer: rules hold (a heron upgrade closes nothing of it) (D-39)", s == 201 and not bad, f"{s} {bad} {js}")


# ---- Q-YANK (R-23, R-24) --------------------------------------------------------------------

def q_yank(svc):
    svc.reset()
    for v in ("1.0", "2.0", "2.1", "3.0"):
        rel(svc, "heron", "libz", v)
    rel(svc, None, "libz", "2.0.0")
    adv(svc, "H1", "heron", "libz", [(None, "2.0")], 95, 0)
    scan(svc, "d3", [("heron", "libz", "1.0")], 0)
    body = {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 1}
    expect("yank without token -> 401", svc.post("/yanks", None, body), 401, "unauthenticated")
    for who, tok in (("scanner", SCAN), ("ops", OPS), ("team", T1)):
        expect(f"{who} yank -> 403", svc.post("/yanks", tok, body), 403, "forbidden")
    expect("scanner yank with bad body -> 403 (permission before body)", svc.post("/yanks", SCAN, {"x": 1}), 403, "forbidden")
    for label, b in (("extra field", {**body, "reason": "x"}), ("missing version", {k: v for k, v in body.items() if k != "version"}),
                     ("missing day", {k: v for k, v in body.items() if k != "day"}),
                     ("missing package", {k: v for k, v in body.items() if k != "package"}),
                     ("invalid heron version", {**body, "version": "2.0-1"}), ("day -1", {**body, "day": -1}),
                     ("day string", {**body, "day": "1"}), ("bad package name", {**body, "package": "LibZ"}),
                     ("version number", {**body, "version": 2})):
        expect(f"yank {label} -> 422", svc.post("/yanks", FEED, b), 422, "validation_failed")
    expect("yank without Idempotency-Key -> 422", svc.post("/yanks", FEED, body, key=None), 422, "validation_failed")
    expect("yank with 201-char key -> 422", svc.post("/yanks", FEED, body, key="k" * 201), 422, "validation_failed")
    expect("yank of an unreleased version -> 409 unknown_release", yank(svc, "heron", "libz", "2.2", 1), 409, "unknown_release")
    expect("yank in the wrong ecosystem -> 409 unknown_release", yank(svc, "wren", "libz", "2.0.0", 1), 409, "unknown_release")
    expect("yank of plain libz 2.0 (not a plain version) -> 422", yank(svc, None, "libz", "2.0", 1), 422, "validation_failed")
    s, js = plan(svc, 1, 1, key="plan-before-yank")
    check("before the yank the plan may use 2.0", s == 201 and len(js["plan"]["upgrades"]) == 1, f"{s} {js}")
    first = (s, js)
    s, js = yank(svc, "heron", "libz", "2.0.0", 2, key="yank-1")
    check("yank 2.0.0 -> 200 record names 2.0 as released", s == 200 and js == {"yank": {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 2}}
          and list(js["yank"]) == ["ecosystem", "package", "version", "day"], f"{s} {js}")
    check("yank key replay -> same answer", yank(svc, "heron", "libz", "2.0.0", 2, key="yank-1") == (s, js))
    expect("same key, other body -> 409 idempotency_key_reuse", yank(svc, "heron", "libz", "2.1", 2, key="yank-1"), 409, "idempotency_key_reuse")
    expect("yank again (same text) -> 409 already_yanked", yank(svc, "heron", "libz", "2.0", 2), 409, "already_yanked")
    expect("yank again (other spelling 0!2) -> 409 already_yanked", yank(svc, "heron", "libz", "0!2", 2), 409, "already_yanked")
    expect("yank at a stale day -> 409 stale_time (before state)", yank(svc, "heron", "libz", "2.0", 1), 409, "stale_time")
    expect("yank of unknown release at a stale day -> stale_time", yank(svc, "heron", "libz", "9.9", 1), 409, "stale_time")
    check("plan made before the yank replays unchanged", plan(svc, 1, 1, key="plan-before-yank") == first)
    s, js = plan(svc, 2, 5)
    ups = js["plan"]["upgrades"] if s == 201 else None
    check("after the yank no plan moves to 2.0 (any spelling); d3 still gets a closer (2.1 or 3.0)",
          ups is not None and len(ups) == 1 and ups[0]["deployment_id"] == "d3" and ups[0]["version"] in ("2.1", "3.0"), f"{s} {js}")
    yank(svc, "heron", "libz", "2.1", 3)
    yank(svc, "heron", "libz", "3.0", 3)
    s, js = plan(svc, 3, 5)
    check("every closer yanked -> no upgrade", s == 201 and js["plan"]["upgrades"] == [], f"{s} {js}")
    s, js = scan(svc, "d1", [("heron", "libz", "2.0")], 3)
    check("a scan may still report a yanked release -> 200", s == 200, f"{s} {js}")
    s, js = scan(svc, "d2", [("heron", "libz", "1.0")], 3)
    rows = [r for r in exposures(svc) if r["deployment_id"] == "d2"]
    check("exposures on unyanked versions as before", len(rows) == 1, str(rows))
    expect("yank raised the highest day (release at day 2 -> stale)", rel(svc, None, "libq", "1.0.0", 2), 409, "stale_time")
    s, js = yank(svc, None, "libz", "2.0.0", 3)
    check("plain yank without ecosystem -> 200 with ecosystem plain", s == 200 and js == {"yank": {"ecosystem": "plain", "package": "libz", "version": "2.0.0", "day": 3}}, f"{s} {js}")
    rel(svc, "heron", "libz", "4.0", 4)
    s, js = plan(svc, 4, 5)
    check("the only unyanked closer 4.0 is used (d3; d1/d2 not windowed on day 4)", s == 201 and js["plan"]["upgrades"] ==
          [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "4.0"}], f"{s} {js}")


# ---- Q-FREEZE (R-25, R-26) ------------------------------------------------------------------

def q_freeze(svc):
    svc.reset()
    rel(svc, "wren", "libz", "1.0.0")
    rel(svc, "wren", "libz", "2.0.0")
    for d in ("d1", "d2", "d3"):
        scan(svc, d, [("wren", "libz", "1.0.0")], 0)
    adv(svc, "W1", "wren", "libz", [(None, "2.0.0")], 95, 0)
    for d in ("d1", "d2"):
        svc.post(f"/deployments/{d}/changes", OPS, {"day": 0, "windows": list(range(7))})
    body = {"deployment_id": "d1", "from": 1, "until": 2, "day": 1}
    expect("freeze without token -> 401", svc.post("/freezes", None, body), 401, "unauthenticated")
    for who, tok in (("feed", FEED), ("scanner", SCAN)):
        expect(f"{who} freeze -> 403", svc.post("/freezes", tok, body), 403, "forbidden")
    for label, b in (("extra field", {**body, "note": "x"}), ("missing until", {k: v for k, v in body.items() if k != "until"}),
                     ("missing from", {k: v for k, v in body.items() if k != "from"}),
                     ("missing deployment_id", {k: v for k, v in body.items() if k != "deployment_id"}),
                     ("from < day", {**body, "from": 0}), ("until < from", {**body, "from": 2, "until": 1}),
                     ("from string", {**body, "from": "1"}), ("until float", {**body, "until": 2.0}),
                     ("deployment_id number", {**body, "deployment_id": 1}), ("deployment_id 'a b' (D-47)", {**body, "deployment_id": "a b"}),
                     ("deployment_id empty (D-47)", {**body, "deployment_id": ""}), ("deployment_id 65 chars (D-47)", {**body, "deployment_id": "d" * 65}), ("day -1", {**body, "day": -1, "from": 0}),
                     ("ecosystem field", {**body, "ecosystem": "plain"})):
        expect(f"freeze {label} -> 422", svc.post("/freezes", OPS, b), 422, "validation_failed")
    expect("freeze without Idempotency-Key -> 422", svc.post("/freezes", OPS, body, key=None), 422, "validation_failed")
    s, js = freeze(svc, "d1", 1, 2, 1, token=T1, key="fz-1")
    check("team freezes own deployment -> 201 exact", s == 201 and js == {"freeze": {"deployment_id": "d1", "from": 1, "until": 2, "day": 1}}
          and list(js["freeze"]) == ["deployment_id", "from", "until", "day"], f"{s} {js}")
    check("freeze key replay -> same answer", freeze(svc, "d1", 1, 2, 1, token=T1, key="fz-1") == (s, js))
    expect("same key, other body -> 409 idempotency_key_reuse", freeze(svc, "d1", 1, 3, 1, token=T1, key="fz-1"), 409, "idempotency_key_reuse")
    r404 = freeze(svc, "d3", 1, 1, 1, token=T1, key="fz-other")
    expect("team freezes another team's deployment -> 404", r404, 404, "not_found")
    check("404 recorded under the key: replay -> same 404 (D-34)", freeze(svc, "d3", 1, 1, 1, token=T1, key="fz-other") == r404)
    expect("ops freezes unknown deployment -> 404", freeze(svc, "nope", 1, 1, 1), 404, "not_found")
    expect("malformed deployment_id at a stale day -> 422 (D-47 body step)", freeze(svc, "a/b", 1, 1, 0), 422, "validation_failed")
    s, js = freeze(svc, "d3", 3, 3, 2)
    check("ops freezes any deployment -> 201", s == 201, f"{s} {js}")
    expect("from < day at a stale day -> 422 (body before stale_time)", freeze(svc, "d1", 0, 1, 1), 422, "validation_failed")
    expect("unknown deployment at a stale day -> 409 stale_time (state after stale)", freeze(svc, "nope", 1, 1, 1), 409, "stale_time")
    expect("other team's deployment at a stale day -> stale_time", freeze(svc, "d3", 1, 1, 1, token=T1), 409, "stale_time")
    expect("freeze raised the highest day (release at day 1 -> stale)", rel(svc, "wren", "libq", "1.0.0", 1), 409, "stale_time")
    s, js = freeze(svc, "d1", 2, 4, 2)
    check("overlapping freeze -> 201", s == 201, f"{s} {js}")
    s, before = svc.get("/deployments/d1", OPS)
    # d1 frozen 1..4, d3 frozen 3..3, d2 never; plans day 2..5
    s, js = plan(svc, 2, 10)
    deps = {u["deployment_id"] for u in js["plan"]["upgrades"]} if s == 201 else None
    check("day 2: frozen d1 gets nothing, d2 and d3 (windows include day 2? d3 every day) upgraded", deps == {"d2", "d3"}, f"{s} {js}")
    s, js = plan(svc, 3, 10)
    deps = {u["deployment_id"] for u in js["plan"]["upgrades"]} if s == 201 else None
    check("day 3: d1 and d3 frozen (from == until == 3 counts)", deps == {"d2"}, f"{s} {js}")
    s, js = plan(svc, 4, 10)
    deps = {u["deployment_id"] for u in js["plan"]["upgrades"]} if s == 201 else None
    check("day 4: d1 frozen (until inclusive)", deps == {"d2", "d3"}, f"{s} {js}")
    s, js = plan(svc, 5, 10)
    deps = {u["deployment_id"] for u in js["plan"]["upgrades"]} if s == 201 else None
    check("day 5: freeze over, d1 upgraded again", deps == {"d1", "d2", "d3"}, f"{s} {js}")
    s, after = svc.get("/deployments/d1", OPS)
    check("freezes do not change the deployment record", before == after, f"{before} {after}")
    s, js = freeze(svc, "d2", 9, 9, 5)
    check("freeze starting in the future -> 201", s == 201)
    s, js = plan(svc, 8, 10)
    check("day 8: future freeze not yet in effect for d2", s == 201 and "d2" in {u["deployment_id"] for u in js["plan"]["upgrades"]}, f"{s} {js}")
    s, js = plan(svc, 9, 10)
    check("day 9: d2 frozen", s == 201 and "d2" not in {u["deployment_id"] for u in js["plan"]["upgrades"]}, f"{s} {js}")


# ---- Q-RULES: randomised quarters against the probe's own model (R-20, R-24, R-26, R-38) ------

def _spell(eco, v, rng):
    """Another text for the same version (or v itself)."""
    if rng.random() < 0.5:
        return v
    if eco == "wren":
        return v.split("+")[0] + f"+s{rng.randint(1, 9)}"
    if eco == "heron":
        return v if "!" in v else "0!" + v
    if eco == "crane":
        return v if ":" in v else "0:" + v
    return v


def _next(eco, last, rng):
    a, b = last
    kind = rng.random()
    if eco == "plain":
        return f"{a}.{b}.0", (a, b + 1)
    if eco == "wren":
        if kind < 0.3:
            return f"{a}.{b}.0-rc.{rng.randint(1, 3)}", (a, b)
        return f"{a}.{b}.0", (a, b + 1)
    if eco == "heron":
        if kind < 0.3:
            return f"{a}.{b}{rng.choice(['a1', 'b2', 'rc1', '.dev0'])}", (a, b)
        if kind < 0.4:
            return f"{a}.{b}.post1", (a, b + 1)
        return f"{a}.{b}", (a, b + 1)
    if kind < 0.3:
        return f"{a}.{b}~rc1-1", (a, b)
    return f"{a}.{b}-{rng.randint(1, 2)}", (a, b + 1)


DEFAULT_PKGS = [("plain", "pk0"), ("wren", "pk0"), ("heron", "pk1"), ("crane", "pk1"), ("wren", "pk2"), ("heron", "pk2"), ("crane", "pk3")]


def q_rules(svc, seeds=(5, 6, 7), n_deps=14, pkgs0=DEFAULT_PKGS, win=(1, 2, 7), slot_choices=(0, 1, 2, 3, 5, 8, 40),
            p_yank=0.3, p_freeze=0.4, n_freeze=1, same_state_days=()):
    for seed in seeds:
        rng = random.Random(seed)
        deps = {f"dep-{i:02}": {"team_id": f"team{i % 3}", "criticality": rng.randint(1, 5),
                                "windows": sorted(rng.sample(range(7), rng.choice(win)))} for i in range(n_deps)}
        teams = [f"team{i}" for i in range(3)]
        reset = {"teams": [{"team_id": t, "token": f"rt2-{seed}-{t}"} for t in teams],
                 "deployments": [{"deployment_id": d, **x} for d, x in deps.items()],
                 "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        svc.reset(reset)
        pkgs = list(pkgs0)
        releases, cursor = {}, {}
        for p in pkgs:
            cursor[p] = (1, 0)
            releases[p] = []
        windows = {d: x["windows"] for d, x in deps.items()}
        running = {d: {} for d in deps}
        frozen, yanked, advisories = {}, {}, {}
        n_adv, plan_up, violations, mismatches, plans = 0, [], [], [], 0
        for day in range(28):
            for p in pkgs:
                if day == 0 or rng.random() < 0.4:
                    for _ in range(2 if day == 0 else 1):
                        text, cursor[p] = _next(p[0], cursor[p], rng)
                        if releases[p] and not older(p[0], releases[p][-1], text):
                            continue
                        s, js = rel(svc, p[0], p[1], text, day)
                        if s == 201:
                            releases[p].append(text)
                        else:
                            violations.append(f"release {p} {text}: {s} {js}")
            for _ in range(rng.choice((0, 1, 2))):
                p = pkgs[rng.randrange(len(pkgs))]
                rl = releases[p]
                i = rng.randrange(len(rl))
                intro = None if rng.random() < 0.2 else _spell(p[0], rl[i], rng)
                if rng.random() < 0.15:
                    fixed = None
                elif i + 1 < len(rl) and rng.random() < 0.7:
                    fixed = _spell(p[0], rl[rng.randrange(i + 1, len(rl))], rng)
                else:
                    fixed, _ = _next(p[0], cursor[p], rng)
                    if not older(p[0], rl[-1], fixed):
                        fixed = None
                if intro is not None and fixed is not None and not older(p[0], intro, fixed):
                    intro = None
                n_adv += 1
                aid = f"AQ{n_adv:03}"
                advisories[aid] = (p[0], p[1], [(intro, fixed)])
                s, js = adv(svc, aid, p[0], p[1], [(intro, fixed)], rng.randint(0, 100), day, lik=rng.randint(0, 1000))
                if s != 201:
                    violations.append(f"advisory {aid} {p} [{intro},{fixed}): {s} {js}")
                    del advisories[aid]
            if day and rng.random() < p_yank:
                p = pkgs[rng.randrange(len(pkgs))]
                cands = [r for r in releases[p][-3:] if not any(same(p[0], r, y) for y in yanked.get(p, ()))]
                if cands:
                    v = rng.choice(cands)
                    s, js = yank(svc, p[0], p[1], _spell(p[0], v, rng), day)
                    if s == 200 and js["yank"]["version"] == v:
                        yanked.setdefault(p, []).append(v)
                    else:
                        violations.append(f"yank {p} {v}: {s} {js}")
            for _ in range(n_freeze if rng.random() < p_freeze else 0):
                d = rng.choice(list(deps))
                start = day + rng.randint(0, 3)
                until = start + rng.randint(0, 4)
                tok = OPS if rng.random() < 0.5 else f"rt2-{seed}-{deps[d]['team_id']}"
                s, js = freeze(svc, d, start, until, day, token=tok)
                if s == 201:
                    frozen.setdefault(d, []).append((start, until))
                else:
                    violations.append(f"freeze {d}: {s} {js}")
            if rng.random() < 0.15:
                d = rng.choice(list(deps))
                windows[d] = sorted(rng.sample(range(7), rng.choice(win)))
                svc.post(f"/deployments/{d}/changes", OPS, {"day": day, "windows": windows[d]})
            changed = set()
            for u in plan_up:
                running[u["deployment_id"]][(u["ecosystem"], u["package"])] = _spell(u["ecosystem"], u["version"], rng)
                changed.add(u["deployment_id"])
            for d in deps:
                if rng.random() < (0.7 if day == 0 else 0.08):
                    for p in rng.sample(pkgs, rng.randint(1, 3)):
                        if releases[p]:
                            running[d][p] = _spell(p[0], rng.choice(releases[p]), rng)
                    changed.add(d)
            for d in sorted(changed):
                s, js = scan(svc, d, [(e, n, v) for (e, n), v in sorted(running[d].items())], day)
                if s != 200:
                    violations.append(f"scan {d}: {s} {js}")
            slots = rng.choice(slot_choices)
            doc = svc.get("/_test/export")[1] if day in same_state_days else None
            s, js = plan(svc, day, slots)
            if doc is not None:
                s2, _ = svc.call("POST", "/_test/import", body=doc)
                again = plan(svc, day, slots)
                check(f"seed {seed} day {day}: same state (export/import) gives the same plan", s2 == 204 and again == (s, js),
                      f"{s2} {again} vs {(s, js)}")
            plans += 1
            if s != 201:
                violations.append(f"day {day}: plan answered {s} {js}")
                plan_up = []
                continue
            bad = rule_violations(js["plan"], slots, day, windows, frozen, running, releases, yanked, advisories)
            violations += [f"seed {seed} day {day}: {b}" for b in bad]
            plan_up = js["plan"]["upgrades"] if not bad else []
            want = sorted((d, a, running[d][(e, n)]) for a, (e, n, rs) in advisories.items() for d in deps
                          if (e, n) in running[d] and inside(e, running[d][(e, n)], rs))
            got = sorted((r["deployment_id"], r["advisory_id"], r["version"]) for r in exposures(svc))
            if got != want:
                mismatches.append(f"seed {seed} day {day}: {len(got)} listed vs {len(want)} by model; "
                                  f"first diff {sorted(set(got) ^ set(want))[:2]}")
        check(f"seed {seed}: rules 3/4 in slots, freezes, yanks on {plans} plans; every request accepted", not violations, "; ".join(violations[:4]))
        check(f"seed {seed}: exposures (with version text as scanned) equal the model every day", not mismatches, "; ".join(mismatches[:3]))


# ---- Q-GROUP: slot groups and free joins (WO-7 hard constraint 1) ----------------------------

GROUP_RESET = {
    "teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
    "deployments": [{"deployment_id": f"g{i}", "team_id": "t1" if i % 2 else "t2", "criticality": 1 + i % 5,
                     "windows": [1] if i == 6 else list(range(7))} for i in range(8)],
    "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS,
}


def group_world_a(svc, day=7):
    """heron libz group: spellings of one version, a deployment already past an older closer, a yanked
    target (3.0, yanked as 3.0.0), an unwindowed deployment (g6) and a frozen one (g7) in the group;
    plus one plain exposure. Plans are asked on `day` (day % 7 == 0)."""
    svc.reset(GROUP_RESET)
    for v in ("1.0", "2.0", "2.5", "3.0", "3.1"):
        rel(svc, "heron", "libz", v)
    rel(svc, "plain", "pz", "1.0.0")
    rel(svc, "plain", "pz", "2.0.0")
    run = {"g0": "1.0", "g1": "1.0.0", "g2": "0!1", "g3": "2.5", "g4": "3.0", "g5": "1.0", "g6": "1.0", "g7": "1.0"}
    for d, v in run.items():
        pk = [("heron", "libz", v)] + ([(None, "pz", "1.0.0")] if d == "g0" else [])
        scan(svc, d, pk, 0)
    adv(svc, "HA", "heron", "libz", [(None, "3.0")], 80, 0)
    adv(svc, "HB", "heron", "libz", [("2.5", "3.1")], 95, 0)
    svc.post("/advisories/HB/exploited", FEED, {"day": 1})
    adv(svc, "PA", None, "pz", [(None, "2.0.0")], 10, 1)
    yank(svc, "heron", "libz", "3.0.0", 2)
    freeze(svc, "g7", day, day, 2)
    windows = {d["deployment_id"]: d["windows"] for d in GROUP_RESET["deployments"]}
    running = {d: {("heron", "libz"): v} for d, v in run.items()}
    running["g0"][("plain", "pz")] = "1.0.0"
    releases = {("heron", "libz"): ["1.0", "2.0", "2.5", "3.0", "3.1"], ("plain", "pz"): ["1.0.0", "2.0.0"]}
    advisories = {"HA": ("heron", "libz", [(None, "3.0")]), "HB": ("heron", "libz", [("2.5", "3.1")]),
                  "PA": ("plain", "pz", [(None, "2.0.0")])}
    return windows, {"g7": [(day, day)]}, running, releases, {("heron", "libz"): ["3.0"]}, advisories


def group_world_b(svc, with_crane=True):
    """wren group of six windowed deployments plus (optionally) a one-deployment crane group."""
    svc.reset(GROUP_RESET)
    for v in ("1.0.0", "2.0.0", "3.0.0"):
        rel(svc, "wren", "libw", v)
    rel(svc, "crane", "libc", "1.0")
    rel(svc, "crane", "libc", "2.0")
    for i in range(6):
        scan(svc, f"g{i}", [("wren", "libw", "1.0.0")] + ([("crane", "libc", "1.0")] if with_crane and i == 0 else []), 0)
    adv(svc, "WA", "wren", "libw", [(None, "2.0.0")], 50, 0)
    if with_crane:
        adv(svc, "CA", "crane", "libc", [(None, "2.0")], 90, 0)
    windows = {d["deployment_id"]: d["windows"] for d in GROUP_RESET["deployments"]}
    running = {f"g{i}": {("wren", "libw"): "1.0.0"} for i in range(6)}
    if with_crane:
        running["g0"][("crane", "libc")] = "1.0"
    releases = {("wren", "libw"): ["1.0.0", "2.0.0", "3.0.0"], ("crane", "libc"): ["1.0", "2.0"]}
    advisories = {"WA": ("wren", "libw", [(None, "2.0.0")])}
    if with_crane:
        advisories["CA"] = ("crane", "libc", [(None, "2.0")])
    return windows, {}, running, releases, {}, advisories


def q_groups(svc):
    for slots in (0, 1, 2, 3, 10):
        model = group_world_a(svc)
        s, js = plan(svc, 7, slots)
        pl = js.get("plan", {}) if isinstance(js, dict) else {}
        ups = pl.get("upgrades", [])
        bad = rule_violations(pl, slots, 7, *model)
        check(f"group A slots {slots}: rules 3/4 in slots, freeze, yank hold", s == 201 and not bad, f"{s} {bad} {str(js)[:300]}")
        check(f"group A slots {slots}: no upgrade of unwindowed g6 or frozen g7",
              not any(u.get("deployment_id") in ("g6", "g7") for u in ups), str(ups))
        check(f"group A slots {slots}: no upgrade to the yanked 3.0 under any spelling",
              not any(u.get("ecosystem") == "heron" and same("heron", u.get("version", "0"), "3.0") for u in ups), str(ups))
        if slots >= 10:
            heron = {u["deployment_id"] for u in ups if u.get("ecosystem") == "heron"}
            check(f"group A slots {slots}: every windowed, unfrozen member has a heron upgrade (rule 4 with joins)",
                  heron == {"g0", "g1", "g2", "g3", "g4", "g5"}, str(ups))
    # determinism: same state (export/import) gives the same plan
    group_world_a(svc)
    s, doc = svc.get("/_test/export")
    first = plan(svc, 7, 2)
    s2, _ = svc.call("POST", "/_test/import", body=doc)
    again = plan(svc, 7, 2)
    check("group A: same state (export/import) gives the same plan", s2 == 204 and again == first, f"{again} vs {first}")
    # rule 4 with joins: under slots, every closable member must be joined even when it is free
    for slots, crane in ((1, True), (2, True), (5, True), (5, False), (1, False)):
        model = group_world_b(svc, with_crane=crane)
        s, js = plan(svc, 7, slots)
        pl = js.get("plan", {}) if isinstance(js, dict) else {}
        bad = rule_violations(pl, slots, 7, *model)
        check(f"group B slots {slots} crane {crane}: rules 3/4 in slots hold", s == 201 and not bad, f"{s} {bad} {str(js)[:300]}")
        ups = pl.get("upgrades", [])
        if slots > (2 if crane else 1):
            wren = sorted(u["deployment_id"] for u in ups if u.get("ecosystem") == "wren")
            check(f"group B slots {slots} crane {crane}: all six wren members upgraded (free joins required under slots)",
                  wren == [f"g{i}" for i in range(6)], str(wren))
        if crane and slots >= 5:
            check(f"group B slots {slots}: crane exposure closed too", any(u.get("ecosystem") == "crane" for u in ups), str(ups))
    # a freeze that starts after the plan's day and a window change on the plan's day apply to the group
    model = list(group_world_b(svc, with_crane=False))
    freeze(svc, "g1", 8, 9, 7)
    svc.post("/deployments/g2/changes", OPS, {"day": 7, "windows": [3]})
    model[0] = dict(model[0], g2=[3])
    model[1] = {"g1": [(8, 9)]}
    s, js = plan(svc, 7, 3)
    bad = rule_violations(js.get("plan", {}), 3, 7, *model)
    wren = sorted(u["deployment_id"] for u in js.get("plan", {}).get("upgrades", []))
    check("group B: g1 (frozen from tomorrow) joins today, g2 (window moved off today) does not",
          s == 201 and not bad and "g1" in wren and "g2" not in wren, f"{bad} {wren}")
    s, js = plan(svc, 8, 3)
    bad = rule_violations(js.get("plan", {}), 3, 8, *model)
    check("group B day 8: rules hold with g1 frozen", s == 201 and not bad and
          not any(u["deployment_id"] == "g1" for u in js["plan"]["upgrades"]), f"{bad} {js}")


def q_rules_groups(svc):
    """Group-heavy randomised quarters: 30 deployments sharing few non-plain packages, few slots,
    many freezes and yanks; same-state determinism checked on two days."""
    pk = [("wren", "pk0"), ("heron", "pk0"), ("crane", "pk1"), ("heron", "pk2"), ("plain", "pk3")]
    q_rules(svc, seeds=(8, 9, 10), n_deps=30, pkgs0=pk, win=(2, 7, 7), slot_choices=(1, 1, 2, 2, 3, 4),
            p_yank=0.5, p_freeze=0.8, n_freeze=3, same_state_days=(9, 20))


# ---- Q-DUR / Q-XFER (R-27) -------------------------------------------------------------------

def s2_world(svc):
    svc.reset()
    recorded = []
    steps = [
        ("w-1", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "1.0", "day": 0}),
        ("w-2", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}),
        ("w-3", "/releases", FEED, {"ecosystem": "heron", "package": "libz", "version": "3.0", "day": 0}),
        ("w-4", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 0}),
        ("w-5", "/deployments/d1/scans", SCAN, {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1.0.0"},
                                                                        {"package": "libz", "version": "1.0.0"}]}),
        ("w-6", "/deployments/d3/scans", SCAN, {"day": 1, "packages": [{"ecosystem": "heron", "package": "libz", "version": "1"}]}),
        ("w-7", "/advisories", FEED, {"advisory_id": "H1", "ecosystem": "heron", "package": "libz",
                                      "ranges": [{"introduced": None, "fixed": "2.0.0"}], "severity": 90, "likelihood": 5, "day": 1}),
        ("w-8", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "2", "day": 2}),
        ("w-9", "/freezes", T1, {"deployment_id": "d1", "from": 3, "until": 4, "day": 2}),
        ("w-10", "/freezes", OPS, {"deployment_id": "d3", "from": 3, "until": 3, "day": 2}),
        ("w-11", "/yanks", FEED, {"ecosystem": "heron", "package": "libz", "version": "9.0", "day": 2}),
        ("w-12", "/plans", OPS, {"day": 3, "slots": 4}),
    ]
    for key, path, tok, body in steps:
        recorded.append((key, path, tok, body, svc.post(path, tok, body, key=key)))
    return recorded


def s2_snapshot(svc):
    out = {"summary": svc.get("/summary", OPS), "exposures": exposures(svc), "H1": svc.get("/advisories/H1", OPS)}
    for d in ("d1", "d2", "d3"):
        out[d] = svc.get(f"/deployments/{d}", OPS)
    return out


def s2_verify(svc, before, recorded, label):
    after = s2_snapshot(svc)
    for k in before:
        check(f"{label}: {k} same as before", after[k] == before[k], f"{str(after[k])[:150]} vs {str(before[k])[:150]}")
    for key, path, tok, body, answer in recorded:
        check(f"{label}: key {key} ({path}) replays first answer", svc.post(path, tok, body, key=key) == answer, str(answer)[:150])
    expect(f"{label}: yank still in force (already_yanked)", yank(svc, "heron", "libz", "2.0", 3), 409, "already_yanked")
    s, js = plan(svc, 4, 5)
    check(f"{label}: day 4 plan: d3 (freeze over) to 3.0, yanked 2.0 still excluded",
          s == 201 and js["plan"]["upgrades"] == [{"deployment_id": "d3", "ecosystem": "heron", "package": "libz", "version": "3.0"}], f"{s} {js}")
    expect(f"{label}: highest day kept", rel(svc, None, "libq", "1.0.0", 1), 409, "stale_time")


def q_durability(svc, container):
    if not container:
        check("skipped (no --container)", True)
        return
    recorded = s2_world(svc)
    check("world built (every step accepted)", all(r[4][0] in (200, 201) for r in recorded[:10]) and recorded[10][4][0] == 409,
          str([(r[0], r[4][0]) for r in recorded]))
    before = s2_snapshot(svc)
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
    s2_verify(svc, before, recorded, "after kill")


def q_transfer(svc):
    recorded = s2_world(svc)
    before = s2_snapshot(svc)
    s, doc = svc.get("/_test/export")
    check("export 200", s == 200 and doc is not None, str(s))
    svc.reset()
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("import 204", s == 204, f"{s} {js}")
    s, doc2 = svc.get("/_test/export")
    check("stage-2 document round-trips exactly (export after import equals the import)", doc2 == doc)
    s2_verify(svc, before, recorded, "after import")
    s, doc = svc.get("/_test/export")
    snap = s2_snapshot(svc)
    text = json.dumps(doc)
    for label, old, new in (("yank version", '"version": "2"', '"version": "3.0"'), ("freeze until", '"until": 4', '"until": 40')):
        if old in text:
            s, js = svc.call("POST", "/_test/import", raw=text.replace(old, new, 1))
            check(f"tampered export ({label} changed) -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    check("failed imports changed nothing", s2_snapshot(svc) == snap)


# ---- Q-S1IMPORT (R-28) --------------------------------------------------------------------------

def q_s1import(svc, s1_url):
    if not s1_url:
        check("skipped (no --s1-url)", False, "Q-S1IMPORT needs the frozen stage-1 service")
        return
    one = S1.Svc(s1_url)
    recorded = S1.durable_world(one)            # stage-1 policy world + releases, token, scan, plan
    extra = [("s1-x1", "/advisories/A9/exploited", FEED, {"day": 10}),
             ("s1-x2", "/deployments/d2/changes", OPS, {"day": 10, "criticality": 4}),
             ("s1-x3", "/releases", FEED, {"package": "libz", "version": "9.9.9", "day": 10})]
    for key, path, tok, body in extra:
        recorded.append((key, path, tok, body, one.post(path, tok, body, key=key)))
    raw = {}
    for key, path, tok, body, _ in recorded:     # the exact bytes stage 1 answers on replay
        r = one.h.post(path, content=json.dumps(body), headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": key,
                                                                "Content-Type": "application/json"})
        raw[key] = (r.status_code, r.content)
    s1_snap = {"summary": one.get("/summary", OPS), "exposures": S1.exposures(one)}
    for d in ("d1", "d2", "d3"):
        s1_snap[d] = one.get(f"/deployments/{d}", OPS)
    for a in ("A9", "A2", "A10", "B1", "NF"):
        s1_snap[a] = one.get(f"/advisories/{a}", OPS)
    s, doc = one.get("/_test/export")
    check("stage-1 export 200", s == 200 and isinstance(doc, dict), str(s))
    svc.reset()
    s2_before = s2_snapshot(svc)
    # tampered and foreign stage-1 documents first: 422, nothing changes
    text = json.dumps(doc)
    tampered = text.replace('"9.9.9"', '"9.9.8"', 1)
    s, js = svc.call("POST", "/_test/import", raw=tampered)
    check("tampered stage-1 document -> 422", tampered != text and err((s, js), 422, "validation_failed"), f"{s} {js}")
    unsigned = copy.deepcopy(doc)
    for k in [k for k in unsigned if k.lower() in ("mac", "signature", "sig", "hmac")]:
        del unsigned[k]
    s, js = svc.call("POST", "/_test/import", body=unsigned)
    check("stage-1 document without its signature -> 422", err((s, js), 422, "validation_failed"), f"{s} {js} keys={list(doc)}")
    check("refused imports changed nothing", s2_snapshot(svc) == s2_before)
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("stage-1 export imported -> 204", s == 204, f"{s} {js}")
    for key, path, tok, body, _ in recorded:
        r = svc.h.post(path, content=json.dumps(body), headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": key,
                                                                "Content-Type": "application/json"})
        check(f"replay of stage-1 key {key} ({path}) byte-identical", (r.status_code, r.content) == raw[key],
              f"{r.status_code} {r.content[:160]!r} vs {raw[key][0]} {raw[key][1][:160]!r}")
    plain = PlainSvc(svc.url)
    for k, v in s1_snap.items():
        if k == "exposures":
            got = S1.exposures(plain)
            check("exposures carried over (with opened_day/fix_by), ecosystem plain", got == v, f"{str(got)[:200]} vs {str(v)[:200]}")
        elif k in ("d1", "d2", "d3"):
            got = plain.get(f"/deployments/{k}", OPS)
            check(f"deployment {k} carried over, packages plain", got == v, f"{got} vs {v}")
        elif k == "summary":
            check("summary carried over", svc.get("/summary", OPS) == v, f"{svc.get('/summary', OPS)} vs {v}")
        else:
            got = plain.get(f"/advisories/{k}", OPS)
            check(f"advisory {k} carried over, plain", got == v, f"{got} vs {v}")
    expect("highest day carried over (release at day 9 -> stale)", rel(svc, None, "libq", "1.0.0", 9), 409, "stale_time")
    expect("retired team token still 401", svc.get("/deployments/d1", T1), 401, "unauthenticated")
    s, _ = svc.get("/deployments/d1", "t1-new")
    check("rotated team token works", s == 200, str(s))
    expect("plan of day 10 exists (409 already_planned)", plan(svc, 10, 1), 409, "already_planned")
    expect("stage-1 releases are plain releases (plain libz 1.2.0 again -> 409)", rel(svc, None, "libz", "1.2.0", 11), 409, "already_released")
    s, js = rel(svc, "heron", "libz", "1.2.0", 11)
    check("but heron libz is a different package -> 201", s == 201, f"{s} {js}")
    s, js = rel(svc, None, "libz", "5.0.0", 11)
    check("new request answers in the stage-2 format (ecosystem in the release)",
          s == 201 and js == {"release": {"ecosystem": "plain", "package": "libz", "version": "5.0.0", "day": 11}}, f"{s} {js}")
    s, js = yank(svc, None, "libz", "1.3.0", 11)
    check("yank of a stage-1 release -> 200", s == 200 and js["yank"]["version"] == "1.3.0", f"{s} {js}")
    s, js = plan(svc, 14, 5)
    check("quarter continues: plan for day 14 -> 201 and never 1.3.0",
          s == 201 and all(u["ecosystem"] == "plain" and u["version"] != "1.3.0" for u in js["plan"]["upgrades"]), f"{s} {js}")
    s, js = svc.get("/_test/export")
    s2, js2 = svc.call("POST", "/_test/import", body=js)
    check("after a stage-1 import, the stage-2 export imports again", s == 200 and s2 == 204, f"{s} {s2} {js2}")
    for key, path, tok, body, _ in recorded[:3]:
        r = svc.h.post(path, content=json.dumps(body), headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": key,
                                                                "Content-Type": "application/json"})
        check(f"after stage-2 re-export/import, stage-1 key {key} still byte-identical", (r.status_code, r.content) == raw[key])


# ---- Q-DASH-SERVE: the page itself; the browser check is dash.py (R-29) ------------------------

def q_dash_serve(svc):
    t0 = time.monotonic()
    r = svc.h.get("/dashboard")
    dt = time.monotonic() - t0
    check("GET /dashboard without token -> 200", r.status_code == 200, str(r.status_code))
    check("Content-Type text/html; charset=utf-8", r.headers.get("content-type", "").replace(" ", "").lower() == "text/html;charset=utf-8",
          r.headers.get("content-type"))
    check(f"served within 1 s ({dt:.3f} s)", dt < 1.0)
    body = r.text.lower()
    ext = [m for m in ("http://", "https://", "src=\"//", "href=\"//", "url(//", "@import") if m in body]
    check("no external URL in the page", not ext, str(ext))
    for tid in ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error", "exposures-ecosystem", "exposures"):
        if tid in ("dashboard-error", "exposures"):
            continue
        check(f"page contains data-testid {tid}", f'data-testid="{tid}"' in r.text or f"data-testid='{tid}'" in r.text)
    s, js = svc.get("/dashboard", "nope")
    check("dashboard with a bad token is still 200 (needs no token)", s == 200, str(s))


# ---- Q-AUTH2: callers for the new endpoints ---------------------------------------------------

def q_auth(svc):
    svc.reset()
    expect("POST /yanks unknown token -> 401", svc.post("/yanks", "bad", {"x": 1}), 401, "unauthenticated")
    expect("POST /freezes unknown token -> 401", svc.post("/freezes", "bad", {"x": 1}), 401, "unauthenticated")
    expect("GET /yanks -> 405", svc.get("/yanks", FEED), 405, "method_not_allowed")
    expect("GET /freezes -> 405", svc.get("/freezes", OPS), 405, "method_not_allowed")
    expect("POST /dashboard -> 405", svc.post("/dashboard", OPS, {}), 405, "method_not_allowed")


PROBES = {"Q-ECO": q_eco, "Q-PAGE2": q_page, "Q-VER": q_versions, "Q-SAME": q_same, "Q-SLOT": q_slots,
          "Q-YANK": q_yank, "Q-FREEZE": q_freeze, "Q-RULES": q_rules, "Q-GROUP": q_groups, "Q-RULESG": q_rules_groups, "Q-XFER": q_transfer,
          "Q-DASH-SERVE": q_dash_serve, "Q-AUTH2": q_auth, "Q-S1IMPORT": None, "Q-DUR": None}
S1_SET = [n for n in S1.PROBES if n != "P-PLAN14"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--container")
    ap.add_argument("--s1-url")
    ap.add_argument("--only")
    ap.add_argument("--skip", default="")
    a = ap.parse_args()
    svc, plain = Svc(a.url), PlainSvc(a.url)
    names = a.only.split(",") if a.only else list(PROBES) + S1_SET
    names = [n for n in names if n not in a.skip.split(",")]
    for name in names:
        CURRENT[0] = name
        try:
            if name == "Q-DUR":
                q_durability(svc, a.container)
            elif name == "Q-S1IMPORT":
                q_s1import(svc, a.s1_url)
            elif name == "P-DUR":
                S1.p_durability(plain, a.container)
            elif name in PROBES:
                PROBES[name](svc)
            else:
                S1.PROBES[name](plain)
        except Exception as e:  # noqa: BLE001
            check("probe crashed", False, f"{type(e).__name__}: {e}"[:300])
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    for name, _, detail in failed:
        print(f"FAILED {name}: {detail}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
