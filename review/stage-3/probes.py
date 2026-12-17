"""Inspector probes for stage 3, written from spec-stage-3.md (with stage-1 and stage-2) and the
brief's decisions D-50..D-73.

    python probes.py URL [--container NAME] [--s1-url URL] [--s2-url URL] [--only T-X,Q-Y] [--skip ...]
                         [--no-regression]

Run with the buildathon venv's python (httpx). Three sets:

* T-… stage-3 probes (this file).
* Q-… the stage-2 probe set (`review/stage-2/probes.py`) and P-… the stage-1 set, re-run as
  regression through clients that check and then remove the two fields stage 3 adds:
  `requires` on release records (must be `[]`, those probes never send requirements) and `via`
  on exposure records (must be a list of names, right after `version`).

The version oracle is the inspector's spec-derived `ver` (stage-2 baseline). The rule-3/rule-4
model here is independent of the inspector's baseline-3 planner: rule 4 is decided by brute force
over every assignment of newer versions to the packages connected to the exposed one.
With --container, T-DUR3 (and Q-DUR, P-DUR) hard-kill that container and start it again.
--s1-url / --s2-url: running frozen stage-1 (9c7d37c6) and stage-2 (dc78c437) services.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import copy
import importlib.util
import itertools
import json
import os
import random
import subprocess
import sys
import time

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S2 = _load("s2probes", os.path.join(HERE, "..", "stage-2", "probes.py"))
S1 = S2.S1
MODEL = S2.MODEL
FEED, SCAN, OPS, T1, T2 = S1.FEED, S1.SCAN, S1.OPS, S1.T1, S1.T2
check, expect, err, CURRENT, RESULTS = S1.check, S1.expect, S1.err, S1.CURRENT, S1.RESULTS
vkey, older, same = S2.vkey, S2.older, S2.same
EXP_KEYS = ["deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
            "fix_by", "exploited", "overdue"]
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


def fix_by(day, sev):
    return day + next(n for floor, n in BANDS if sev >= floor)


def within(eco, text, rng):
    """Whether version `text` (None: not run) is inside one range {introduced, fixed}."""
    if text is None:
        return False
    k = vkey(eco, text)
    lo, hi = rng["introduced"], rng["fixed"]
    return (lo is None or k >= vkey(eco, lo)) and (hi is None or k < vkey(eco, hi))


# ---- regression clients -----------------------------------------------------------------------

def strip3(node, path):
    if isinstance(node, list):
        return [strip3(x, path) for x in node]
    if not isinstance(node, dict):
        return node
    out = {}
    for k, v in node.items():
        if k == "release" and isinstance(v, dict) and "version" in v:
            if v.get("requires") != []:
                check(f"T-REG release record carries requires [] ({path})", False, str(v)[:200])
            v = {a: b for a, b in v.items() if a != "requires"}
        out[k] = strip3(v, path)
    if "advisory_id" in out and "opened_day" in out and "deployment_id" in out:
        keys = list(out)
        if "via" not in out or not isinstance(out["via"], list) or keys.index("via") != keys.index("version") + 1:
            check(f"T-REG exposure record carries via after version ({path})", False, str(out)[:200])
        out = {a: b for a, b in out.items() if a != "via"}
    return out


class Strip3Svc(S2.Svc):
    def call(self, method, path, token=None, body=None, key="auto", raw=None, params=None, headers=None):
        s, js = super().call(method, path, token, body, key, raw, params, headers)
        return (s, js) if path.startswith("/_test") else (s, strip3(js, path))


class PlainStrip3Svc(S2.PlainSvc):
    def call(self, method, path, token=None, body=None, key="auto", raw=None, params=None, headers=None):
        s, js = super().call(method, path, token, body, key, raw, params, headers)
        return (s, js) if path.startswith("/_test") else (s, strip3(js, path))


Svc = S1.Svc
S2.PlainSvc = PlainStrip3Svc        # Q-S1IMPORT builds its own PlainSvc for stage-1 comparisons


# ---- helpers ----------------------------------------------------------------------------------

def rel(svc, eco, pkg, v, day=0, requires=None, key="auto"):
    body = {"package": pkg, "version": v, "day": day}
    if eco is not None:
        body = {"ecosystem": eco, **body}
    if requires is not None:
        body["requires"] = [{"package": p, "range": {"introduced": a, "fixed": b}} for p, a, b in requires]
    return svc.post("/releases", FEED, body, key=key)


scan, adv, yank, freeze, plan = S2.scan, S2.adv, S2.yank, S2.freeze, S2.plan


def all_exposures(svc, token=OPS, limit=500, **params):
    rows, after = [], None
    while True:
        q = {"limit": limit, **params, **({"after": after} if after else {})}
        s, js = svc.get("/exposures", token, **q)
        if s != 200:
            raise AssertionError(f"GET /exposures {q}: {s} {js}")
        rows += js["exposures"]
        if not js["has_more"]:
            return rows
        after = f"{rows[-1]['deployment_id']}/{rows[-1]['advisory_id']}"


def reset_world(svc, deps, windows=None, crit=None):
    """deps: list of ids, teams t1/t2 alternating; windows every day unless given."""
    body = {"teams": [{"team_id": "t1", "token": T1}, {"team_id": "t2", "token": T2}],
            "deployments": [{"deployment_id": d, "team_id": "t1" if i % 2 == 0 else "t2",
                             "criticality": (crit or {}).get(d, 3),
                             "windows": (windows or {}).get(d, list(range(7)))} for i, d in enumerate(deps)],
            "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
    svc.reset(body)


def via_of(svc, dep):
    return {(r["ecosystem"], r["package"]): r["via"] for r in all_exposures(svc, deployment_id=dep)}


# ---- the probe's own model of requirements, rules 3 and 4 -------------------------------------

def tops(running, needs):
    """running {(eco, pkg): text}; needs(key, text) -> [(req key, range)]. {key: sorted names}."""
    edges = {k: [q for q, _ in needs(k, v) if q in running] for k, v in running.items()}
    required = {q for qs in edges.values() for q in qs}
    via = {k: set() for k in running}
    for t in running:
        if t in required:
            continue
        seen, stack = set(), [t]
        while stack:
            k = stack.pop()
            if k not in seen:
                seen.add(k)
                via[k].add(t[1])
                stack.extend(edges[k])
    return {k: sorted(v) for k, v in via.items()}


class Rules:
    """releases: {(eco, pkg): [(text as released, [(req key, range)])]}; yanked {(eco, pkg): [texts]}."""

    def __init__(self, releases, yanked):
        self.releases, self.yanked = releases, yanked

    def needs(self, k, text):
        for t, req in self.releases.get(k, ()):
            if same(k[0], t, text):
                return req
        return []

    def targets(self, k, cur):
        gone = [vkey(k[0], y) for y in self.yanked.get(k, ())]
        return [t for t, _ in self.releases.get(k, ()) if vkey(k[0], t) > vkey(k[0], cur)
                and vkey(k[0], t) not in gone]

    def broken(self, running, moved):
        """running {key: text} before; moved {key: text}. First broken requirement or None."""
        after = {**running, **moved}
        for k, v in after.items():
            for q, rng in self.needs(k, v):
                if (k in moved or q in moved) and not within(q[0], after.get(q), rng):
                    return (k, v, q, rng, after.get(q))
        return None

    def related(self, k):
        out = set()
        for _, req in self.releases.get(k, ()):
            out |= {q for q, _ in req}
        for other, rows in self.releases.items():
            if any(q == k for _, req in rows for q, _ in req):
                out.add(other)
        return out


def cost_of(upgrades):
    groups = {(u["ecosystem"], u["package"], vkey(u["ecosystem"], u["version"]))
              for u in upgrades if u["ecosystem"] != "plain"}
    return len(groups) + sum(u["ecosystem"] == "plain" for u in upgrades)


def rule_violations3(pl, slots, day, usable, running, rules, open_exp, limit_assign=200000):
    """Rules 3 (stage 2 and the stage-3 sentence) and 4 (sets, slots) for one plan.
    usable(d) -> bool; running {d: {key: text}}; open_exp {d: {key: [ranges of open advisories]}}."""
    bad, done = [], {}
    ups = pl.get("upgrades") if isinstance(pl, dict) else None
    if not isinstance(pl, dict) or pl.get("day") != day or pl.get("slots") != slots \
            or not isinstance(ups, list) or list(pl) != ["day", "slots", "upgrades"]:
        return [f"plan record wrong: {pl}"]
    for u in ups:
        if not isinstance(u, dict) or list(u) != ["deployment_id", "ecosystem", "package", "version"]:
            bad.append(f"upgrade record wrong: {u}")
            continue
        d, k, v = u["deployment_id"], (u["ecosystem"], u["package"]), u["version"]
        if d not in running or not usable(d):
            bad.append(f"{d} not windowed or frozen on day {day}")
            continue
        cur = running[d].get(k)
        if cur is None:
            bad.append(f"{d} does not run {k}")
            continue
        if v not in rules.targets(k, cur):
            bad.append(f"{d} {k} -> {v}: not a released (as released), unyanked version newer than {cur}")
        if k in done.get(d, {}):
            bad.append(f"{d} {k} upgraded twice")
        done.setdefault(d, {})[k] = v
    if bad:
        return bad
    used = cost_of(ups)
    if used > slots:
        bad.append(f"{used} slots used > {slots}")
    for d, moved in done.items():
        problem = rules.broken(running[d], moved)
        if problem:
            bad.append(f"rule 3: {d}: {problem[0]} {problem[1]} requires {problem[2]} in {problem[3]}, would run {problem[4]}")
    if used >= slots or bad:
        return bad
    groups = {(u["ecosystem"], u["package"], vkey(u["ecosystem"], u["version"])) for u in ups if u["ecosystem"] != "plain"}
    for d in sorted(running):
        if not usable(d):
            continue
        mine = done.get(d, {})
        for p, ranges in sorted(open_exp.get(d, {}).items()):
            if p in mine:
                continue
            closers = [t for t in rules.targets(p, running[d][p]) if not any(within(p[0], t, r) for r in ranges)]
            if not closers:
                continue
            comp, todo = {p}, [p]
            while todo:
                k = todo.pop()
                for q in rules.related(k):
                    if q in running[d] and q not in comp:
                        comp.add(q)
                        todo.append(q)
            others = sorted(k for k in comp if k != p and k not in mine)
            choices = [[None] + rules.targets(k, running[d][k]) for k in others]
            n = len(closers)
            for c in choices:
                n *= len(c)
            if n > limit_assign:
                check(f"T-MODEL rule-4 brute force small enough ({d} {p}: {n})", False, "probe world too large")
                continue
            found = None
            for v in closers:
                for combo in itertools.product(*choices):
                    moved = {**mine, p: v, **{k: t for k, t in zip(others, combo) if t is not None}}
                    extra = [{"ecosystem": k[0], "package": k[1], "version": t} for k, t in moved.items() if k not in mine]
                    cost = sum(1 if e["ecosystem"] == "plain" or (e["ecosystem"], e["package"], vkey(e["ecosystem"], e["version"])) not in groups else 0
                               for e in extra)
                    if used + cost <= slots and rules.broken(running[d], moved) is None:
                        found = {k: t for k, t in moved.items() if k not in mine}
                        break
                if found:
                    break
            if found:
                bad.append(f"rule 4: {used} of {slots} slots while on {d} the set {found} closes an exposure on {p}")
    return bad


# ---- T-REQV / T-REQREC / T-REQIDEM: requirements on releases (T-04..T-09) -------------------

def r_body(requires, eco="wren", pkg="app", v="2.1.0", day=0):
    b = {"ecosystem": eco, "package": pkg, "version": v, "day": day}
    if requires is not ...:
        b["requires"] = requires
    return b


def rq(p, a, b):
    return {"package": p, "range": {"introduced": a, "fixed": b}}


def t_reqv(svc):
    reset_world(svc, ["d1"])
    long_ok = "1.0.0-" + "a" * 58
    bad_cases = [
        ("requires null", r_body(None)),
        ("requires an object", r_body({"package": "libz"})),
        ("requires a string", r_body("libz")),
        ("requires 11 entries", r_body([rq(f"lib{i}", None, None) for i in range(11)])),
        ("entry a string", r_body(["libz"])),
        ("entry null", r_body([None])),
        ("entry missing range", r_body([{"package": "libz"}])),
        ("entry missing package", r_body([{"range": {"introduced": None, "fixed": None}}])),
        ("entry with ecosystem", r_body([{"ecosystem": "wren", **rq("libz", None, None)}])),
        ("entry with an extra field", r_body([{**rq("libz", None, None), "note": "x"}])),
        ("package upper case", r_body([rq("Libz", None, None)])),
        ("package empty", r_body([rq("", None, None)])),
        ("package a number", r_body([{"package": 5, "range": {"introduced": None, "fixed": None}}])),
        ("package leading dash", r_body([rq("-libz", None, None)])),
        ("package 65 chars", r_body([rq("a" * 65, None, None)])),
        ("own package", r_body([rq("app", None, None)])),
        ("own package among others", r_body([rq("libz", None, None), rq("app", "1.0.0", None)])),
        ("same package twice", r_body([rq("libz", None, None), rq("libz", "1.0.0", None)])),
        ("range null", r_body([{"package": "libz", "range": None}])),
        ("range a list", r_body([{"package": "libz", "range": [None, None]}])),
        ("range missing fixed", r_body([{"package": "libz", "range": {"introduced": None}}])),
        ("range extra field", r_body([{"package": "libz", "range": {"introduced": None, "fixed": None, "x": 1}}])),
        ("range bound a number", r_body([rq("libz", 1, None)])),
        ("wren bound not wren (1.2)", r_body([rq("libz", "1.2", None)])),
        ("wren bound heron syntax (1.0.post1)", r_body([rq("libz", None, "1.0.post1")])),
        ("wren bound crane syntax (1:1.0-1)", r_body([rq("libz", "1:1.0-1", None)])),
        ("wren bound with leading zero", r_body([rq("libz", "01.0.0", None)])),
        ("bound 65 chars", r_body([rq("libz", None, long_ok + "a")])),
        ("introduced == fixed", r_body([rq("libz", "1.0.0", "1.0.0")])),
        ("introduced same version as fixed (build)", r_body([rq("libz", "1.0.0", "1.0.0+b7")])),
        ("introduced newer than fixed", r_body([rq("libz", "2.0.0", "1.0.0")])),
        ("plain bound wren pre-release", r_body([rq("libz", "1.0.0-rc1", None)], eco="plain")),
        ("plain release (no ecosystem) with heron bound", {"package": "app", "version": "2.1.0", "day": 0,
                                                            "requires": [rq("libz", "1.0", None)]}),
        ("heron bound wren pre-release", r_body([rq("libz", "1.0.0-rc.1", None)], eco="heron", v="2.1")),
        ("heron introduced same as fixed (1.0 vs 1.0.0)", r_body([rq("libz", "1.0", "1.0.0")], eco="heron", v="2.1")),
        ("crane bound starting with a letter", r_body([rq("libz", "a1.0", None)], eco="crane", v="2.1-1")),
    ]
    for label, body in bad_cases:
        expect(f"{label} -> 422", svc.post("/releases", FEED, body), 422, "validation_failed")
    s, js = svc.post("/releases", FEED, r_body([rq("libz", None, None)]))
    check("after all refusals the release app 2.1.0 is new -> 201", s == 201, f"{s} {js}")
    # validation before the key and before stale_time
    rel(svc, "wren", "libq", "1.0.0", day=5)
    expect("bad requires with a stale day -> 422 (body before stale_time)",
           svc.post("/releases", FEED, r_body([rq("app", None, None)], pkg="app", v="3.0.0", day=1)), 422, "validation_failed")
    s, js = svc.post("/releases", FEED, r_body(None, v="3.0.0", day=5), key="reqv-k1")
    check("refused body with key reqv-k1 -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    s, js = svc.post("/releases", FEED, r_body([], v="3.0.0", day=5), key="reqv-k1")
    check("422 not recorded under the key: same key, valid body -> 201", s == 201, f"{s} {js}")
    # valid shapes
    goods = [
        ("10 entries", r_body([rq(f"lib{i}", None, None) for i in range(10)], v="4.0.0", day=5)),
        ("empty list", r_body([], v="4.1.0", day=5)),
        ("both bounds null", r_body([rq("libz", None, None)], v="4.2.0", day=5)),
        ("only introduced", r_body([rq("libz", "1.0.0-alpha.1", None)], v="4.3.0", day=5)),
        ("only fixed, 64-char bound", r_body([rq("libz", None, long_ok)], v="4.4.0", day=5)),
        ("unreleased required package", r_body([rq("never-released", "1.0.0", "2.0.0")], v="4.5.0", day=5)),
        ("heron bounds", r_body([rq("libz", "1!1.0.post1", "1!2.0rc1")], eco="heron", v="2.1", day=5)),
        ("crane bounds", r_body([rq("libz", "1:1.0~rc1-1", "1:1.0-0.1")], eco="crane", v="2.1-1", day=5)),
        ("plain release with requires", {"package": "app", "version": "2.1.0", "day": 5, "requires": [rq("libz", "1.0.0", "1.2.0")]}),
        ("a requirement naming a package with the release's name in another ecosystem is still self (wren app -> app) - "
         "skipped", None),
    ]
    for label, body in goods:
        if body is None:
            continue
        s, js = svc.post("/releases", FEED, body)
        check(f"{label} -> 201", s == 201, f"{s} {js}")


def t_reqrec(svc):
    reset_world(svc, ["d1"])
    body = {"day": 2, "version": "2.1.0+b1", "requires": [
        {"range": {"fixed": "2.0.0", "introduced": "1.2.0-rc.1"}, "package": "libz"},
        {"package": "abc", "range": {"introduced": None, "fixed": None}}], "package": "app", "ecosystem": "wren"}
    r = svc.h.post("/releases", content=json.dumps(body), headers={"Authorization": f"Bearer {FEED}", "Idempotency-Key": "rec-1",
                                                                     "Content-Type": "application/json"})
    js = r.json() if r.status_code == 201 else r.text
    want = {"release": {"ecosystem": "wren", "package": "app", "version": "2.1.0+b1", "day": 2, "requires": [
        {"package": "libz", "range": {"introduced": "1.2.0-rc.1", "fixed": "2.0.0"}},
        {"package": "abc", "range": {"introduced": None, "fixed": None}}]}}
    check("release record 201 equal to the spec form", r.status_code == 201 and js == want, f"{r.status_code} {js}")
    if r.status_code == 201:
        check("release record keys in order ecosystem, package, version, day, requires",
              list(js["release"]) == ["ecosystem", "package", "version", "day", "requires"], str(list(js["release"])))
        check("requires entries keep the given order; keys package, range; range keys introduced, fixed",
              [list(e) for e in js["release"]["requires"]] == [["package", "range"]] * 2
              and [list(e["range"]) for e in js["release"]["requires"]] == [["introduced", "fixed"]] * 2, str(js))
    s, js = rel(svc, None, "libz", "1.0.0", 2)
    check("release without requires shows requires [] (plain, ecosystem first)",
          s == 201 and js == {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0", "day": 2, "requires": []}}, f"{s} {js}")
    s, js = rel(svc, "heron", "libz", "1.0", 2, requires=[])
    check("requires [] shows []", s == 201 and js["release"]["requires"] == [], f"{s} {js}")
    expect("same version again with other requires -> 409 already_released",
           rel(svc, "wren", "app", "2.1.0", 3, requires=[("libz", None, None)]), 409, "already_released")
    expect("same version spelled with another build, no requires -> 409 already_released",
           rel(svc, "wren", "app", "2.1.0+b2", 3), 409, "already_released")
    s, js = yank(svc, "wren", "app", "2.1.0", 3)
    check("yank answer unchanged (no requires)", s == 200 and js == {"yank": {"ecosystem": "wren", "package": "app", "version": "2.1.0+b1", "day": 3}}, f"{s} {js}")
    s, js = rel(svc, "wren", "app", "2.2.0", 3, requires=[("ghost", "1.0.0", None)])
    check("requiring a package with no release -> 201", s == 201 and js["release"]["requires"][0]["package"] == "ghost", f"{s} {js}")
    # durability of the record through export/import
    s, doc = svc.get("/_test/export")
    svc.reset()
    s2, _ = svc.call("POST", "/_test/import", body=doc)
    r2 = svc.h.post("/releases", content=json.dumps(body), headers={"Authorization": f"Bearer {FEED}", "Idempotency-Key": "rec-1",
                                                                      "Content-Type": "application/json"})
    check("after export/import the key replays the same bytes", s2 == 204 and r2.status_code == 201 and r2.content == r.content,
          f"{s2} {r2.status_code} {r2.content[:200]!r}")


def t_reqidem(svc):
    reset_world(svc, ["d1"])
    b1 = r_body([rq("libz", "1.0.0", None), rq("abc", None, None)])
    first = svc.post("/releases", FEED, b1, key="ri-1")
    check("first -> 201", first[0] == 201, str(first))
    check("same key, same body -> same answer", svc.post("/releases", FEED, b1, key="ri-1") == first)
    reordered = {k: b1[k] for k in reversed(list(b1))}
    check("same key, same body with keys reordered -> same answer", svc.post("/releases", FEED, reordered, key="ri-1") == first)
    expect("same key, a requirement's range changed -> 409 idempotency_key_reuse",
           svc.post("/releases", FEED, r_body([rq("libz", "1.0.1", None), rq("abc", None, None)]), key="ri-1"), 409, "idempotency_key_reuse")
    expect("same key, requirements in another order -> 409 idempotency_key_reuse",
           svc.post("/releases", FEED, r_body([rq("abc", None, None), rq("libz", "1.0.0", None)]), key="ri-1"), 409, "idempotency_key_reuse")
    expect("same key, requires removed -> 409 idempotency_key_reuse",
           svc.post("/releases", FEED, r_body(...), key="ri-1"), 409, "idempotency_key_reuse")
    s = svc.post("/releases", FEED, r_body(..., v="5.0.0"), key="ri-2")
    expect("same key, requires [] added to a body that had none -> 409 idempotency_key_reuse",
           svc.post("/releases", FEED, r_body([], v="5.0.0"), key="ri-2"), 409, "idempotency_key_reuse")
    check("first of ri-2 was 201", s[0] == 201, str(s))


# ---- T-VIA: top-level packages on hand-built graphs (T-10..T-14) ------------------------------

def t_via(svc):
    deps = ["v1", "v2", "v3", "v4", "v5", "v6"]
    reset_world(svc, deps)
    W = "wren"

    def r(pkg, v, req=(), eco=W, day=0):
        s, js = rel(svc, eco, pkg, v, day, requires=list(req))
        if s != 201:
            check(f"setup release {eco} {pkg} {v}", False, f"{s} {js}")

    # chain a -> b -> c ; diamond t -> l, t -> r, l -> base, r -> base, t2 -> base
    r("c", "1.0.0"); r("b", "1.0.0", [("c", None, None)]); r("a", "1.0.0", [("b", None, None)])
    r("base", "1.0.0"); r("l", "1.0.0", [("base", "1.0.0", None)]); r("rr", "1.0.0", [("base", None, "2.0.0")])
    r("t", "1.0.0", [("l", None, None), ("rr", None, None)]); r("t2", "1.0.0", [("base", None, None)])
    # cycle x <-> y ; fed cycle: f -> m, m <-> n
    r("x", "1.0.0", [("y", None, None)]); r("y", "1.0.0", [("x", None, None)])
    r("m", "1.0.0", [("n", None, None)]); r("n", "1.0.0", [("m", None, None)]); r("f", "1.0.0", [("m", None, None)])
    # unrun required package; requirement that does not hold still an edge
    r("p", "1.0.0", [("ghost", None, None)]); r("q", "1.0.0", [("c", "5.0.0", None)])
    # same names in plain: plain a and plain c exist and are not wren's
    r("a", "1.0.0", eco="plain"); r("c", "1.0.0", eco="plain"); r("b", "1.0.0", [("c", None, None)], eco="plain")
    # version change changes the graph: a 2.0.0 requires nothing
    r("a", "2.0.0")
    every = [("a", "b", "c", "base", "l", "rr", "t", "t2", "x", "y", "m", "n", "f", "p", "q")]
    for i, pkgs in enumerate(every):
        for p in pkgs:
            s, js = adv(svc, f"VA-{p}", W, p, [(None, None)], 50, 0)
    for p in ("a", "b", "c"):
        adv(svc, f"VP-{p}", None, p, [(None, None)], 50, 0)
    scans = {
        "v1": [(W, "a", "1.0.0"), (W, "b", "1.0.0"), (W, "c", "1.0.0")],
        "v2": [(W, "base", "1.0.0"), (W, "l", "1.0.0"), (W, "rr", "1.0.0"), (W, "t", "1.0.0"), (W, "t2", "1.0.0")],
        "v3": [(W, "x", "1.0.0"), (W, "y", "1.0.0"), (W, "m", "1.0.0"), (W, "n", "1.0.0"), (W, "f", "1.0.0")],
        "v4": [(W, "p", "1.0.0"), (W, "q", "1.0.0"), (W, "c", "1.0.0")],
        "v5": [(W, "a", "1.0.0+build.7"), (W, "b", "1.0.0"), ("plain", "c", "1.0.0"), ("plain", "b", "1.0.0"), ("plain", "a", "1.0.0")],
        "v6": [(W, "b", "1.0.0")],
    }
    for d, pk in scans.items():
        s, js = scan(svc, d, pk, 1)
        check(f"scan {d} -> 200", s == 200, f"{s} {js}")
    want = {
        "v1": {(W, "a"): ["a"], (W, "b"): ["a"], (W, "c"): ["a"]},
        "v2": {(W, "base"): ["t", "t2"], (W, "l"): ["t"], (W, "rr"): ["t"], (W, "t"): ["t"], (W, "t2"): ["t2"]},
        "v3": {(W, "x"): [], (W, "y"): [], (W, "m"): ["f"], (W, "n"): ["f"], (W, "f"): ["f"]},
        "v4": {(W, "p"): ["p"], (W, "q"): ["q"], (W, "c"): ["q"]},
        "v5": {(W, "a"): ["a"], (W, "b"): ["a"], ("plain", "c"): ["b"], ("plain", "b"): ["b"], ("plain", "a"): ["a"]},
        "v6": {(W, "b"): ["b"]},
    }
    labels = {"v1": "chain", "v2": "diamond with two tops (sorted, no repeats)", "v3": "cycle without a top [] and cycle fed by a top",
              "v4": "unrun required package gives no edge; edge although the requirement does not hold",
              "v5": "re-spelled version uses the release's requirements; same names in plain are other packages",
              "v6": "a lone required package is its own top"}
    for d, w in want.items():
        got = via_of(svc, d)
        check(f"via on {d}: {labels[d]}", got == w, f"{got} vs {w}")
    rows = all_exposures(svc)
    check("every exposure record has exactly the stage-3 keys in order", all(list(x) == EXP_KEYS for x in rows),
          str([list(x) for x in rows if list(x) != EXP_KEYS][:1]))
    first = {(x["deployment_id"], x["advisory_id"]): (x["opened_day"], x["fix_by"]) for x in rows}
    # a plan does not change via
    s, js = plan(svc, 2, 5)
    check("plan accepted", s == 201, f"{s} {js}")
    check("a plan changes no via", via_of(svc, "v1") == want["v1"] and via_of(svc, "v2") == want["v2"])
    # rescan v1 with a at 2.0.0: b and c are no longer reached from a
    s, js = scan(svc, "v1", [(W, "a", "2.0.0"), (W, "b", "1.0.0"), (W, "c", "1.0.0")], 3)
    got = via_of(svc, "v1")
    check("rescan to a version without requirements changes the graph (b top, c via b)",
          got == {(W, "a"): ["a"], (W, "b"): ["b"], (W, "c"): ["b"]}, str(got))
    rows = all_exposures(svc, deployment_id="v1")
    check("via change keeps opened_day and fix_by", all(first[(x["deployment_id"], x["advisory_id"])] == (x["opened_day"], x["fix_by"]) for x in rows))
    # team visibility, filters
    s, js = svc.get("/exposures", T1, deployment_id="v1")
    check("team sees via on its own deployment", s == 200 and all("via" in x for x in js["exposures"]), f"{s}")
    s, js = svc.get("/exposures", OPS, ecosystem="plain")
    check("ecosystem filter keeps via", s == 200 and {(x["deployment_id"], x["package"]): x["via"] for x in js["exposures"]}
          == {("v5", "a"): ["a"], ("v5", "b"): ["b"], ("v5", "c"): ["b"]}, str(js)[:300])


# ---- T-RULE3 / T-RULE4 / T-EXAMPLE: hand-built plans (T-15..T-19) ----------------------------

def example_world(svc, eco, deps=("e1",), slots_note=""):
    reset_world(svc, list(deps))
    releases = {}

    def r(pkg, v, req=()):
        s, js = rel(svc, eco, pkg, v, 0, requires=list(req))
        releases.setdefault((eco, pkg), []).append((v, [((eco, q), {"introduced": a, "fixed": b}) for q, a, b in req]))
        if s != 201:
            check(f"setup release {pkg} {v}", False, f"{s} {js}")

    for v in ("1.0.0", "1.1.0", "2.0.0"):
        r("libz", v)
    r("api", "1.0.0", [("libz", None, "1.1.0")]); r("api", "2.0.0", [("libz", "1.1.0", None)])
    r("worker", "1.0.0", [("libz", None, "1.1.0")]); r("worker", "2.0.0", [("libz", "1.1.0", "2.0.0")])
    adv(svc, "EX1", eco, "libz", [(None, "1.1.0")], 95, 0)
    for d in deps:
        scan(svc, d, [(eco, "api", "1.0.0"), (eco, "libz", "1.0.0"), (eco, "worker", "1.0.0")], 0)
    return Rules(releases, {})


def check_plan(label, js, s, slots, day, deps, rules, running, open_exp, usable=lambda d: True):
    if s != 201:
        check(f"{label}: plan 201", False, f"{s} {js}")
        return None
    bad = rule_violations3(js["plan"], slots, day, usable, running, rules, open_exp)
    check(f"{label}: rules 3 and 4 (probe model)", not bad, "; ".join(bad[:3]) + f" plan={js['plan']['upgrades']}")
    return js["plan"]["upgrades"]


def t_example(svc):
    bundle = lambda d, eco: sorted([(d, eco, "api", "2.0.0"), (d, eco, "libz", "1.1.0"), (d, eco, "worker", "2.0.0")])  # noqa: E731
    for eco in ("plain", "wren"):
        for slots, expect_bundle in ((3, True), (2, False), (1, False), (5, True)):
            rules = example_world(svc, eco)
            running = {"e1": {(eco, "api"): "1.0.0", (eco, "libz"): "1.0.0", (eco, "worker"): "1.0.0"}}
            open_exp = {"e1": {(eco, "libz"): [{"introduced": None, "fixed": "1.1.0"}]}}
            s, js = plan(svc, 1, slots)
            ups = check_plan(f"{eco} example, {slots} slots", js, s, slots, 1, ["e1"], rules, running, open_exp)
            if ups is None:
                continue
            got = sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in ups)
            if expect_bundle:
                check(f"{eco} example, {slots} slots: api and worker to 2.0.0 with libz to 1.1.0 (never 2.0.0)",
                      got == bundle("e1", eco), str(got))
            else:
                check(f"{eco} example, {slots} slots: no set fits, nothing moves (any single or pair breaks a requirement)",
                      got == [], str(got))
    # wren: two deployments share the three slots; 4 slots -> the second joins free (rule 4 with free joins)
    for slots in (3, 4):
        rules = example_world(svc, "wren", deps=("e1", "e2"))
        running = {d: {("wren", "api"): "1.0.0", ("wren", "libz"): "1.0.0", ("wren", "worker"): "1.0.0"} for d in ("e1", "e2")}
        open_exp = {d: {("wren", "libz"): [{"introduced": None, "fixed": "1.1.0"}]} for d in ("e1", "e2")}
        s, js = plan(svc, 1, slots)
        ups = check_plan(f"wren example on two deployments, {slots} slots", js, s, slots, 1, ["e1", "e2"], rules, running, open_exp)
        if ups is not None and slots == 4:
            got = sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"]) for u in ups)
            check(f"wren example on two deployments, {slots} slots: both take the bundle in 3 shared slots (the second joins free)",
                  got == bundle("e1", "wren") + bundle("e2", "wren"), str(got))
    # plain: two deployments, 4 slots: one bundle (3 slots), the other cannot fit (needs 3 more)
    rules = example_world(svc, "plain", deps=("e1", "e2"))
    running = {d: {("plain", "api"): "1.0.0", ("plain", "libz"): "1.0.0", ("plain", "worker"): "1.0.0"} for d in ("e1", "e2")}
    open_exp = {d: {("plain", "libz"): [{"introduced": None, "fixed": "1.1.0"}]} for d in ("e1", "e2")}
    s, js = plan(svc, 1, 4)
    ups = check_plan("plain example on two deployments, 4 slots", js, s, 4, 1, ["e1", "e2"], rules, running, open_exp)
    if ups is not None:
        got = sorted((u["deployment_id"], u["package"], u["version"]) for u in ups)
        check("plain example on two deployments, 4 slots: exactly one full bundle",
              got in ([("e1", "api", "2.0.0"), ("e1", "libz", "1.1.0"), ("e1", "worker", "2.0.0")],
                      [("e2", "api", "2.0.0"), ("e2", "libz", "1.1.0"), ("e2", "worker", "2.0.0")]), str(got))
    # a later worker 3.0.0 accepting libz >= 2.0.0 makes libz 2.0.0 a valid bundle too
    rules = example_world(svc, "plain")
    rel(svc, None, "worker", "3.0.0", 0, requires=[("libz", "2.0.0", None)])
    rules.releases[("plain", "worker")].append(("3.0.0", [(("plain", "libz"), {"introduced": "2.0.0", "fixed": None})]))
    running = {"e1": {("plain", "api"): "1.0.0", ("plain", "libz"): "1.0.0", ("plain", "worker"): "1.0.0"}}
    open_exp = {"e1": {("plain", "libz"): [{"introduced": None, "fixed": "1.1.0"}]}}
    s, js = plan(svc, 1, 3)
    ups = check_plan("plain example with worker 3.0.0, 3 slots", js, s, 3, 1, ["e1"], rules, running, open_exp)
    if ups is not None:
        got = {u["package"]: u["version"] for u in ups}
        check("plain example with worker 3.0.0: a full bundle (libz 1.1.0 with worker 2.0.0, or libz 2.0.0 with worker 3.0.0)",
              got in ({"api": "2.0.0", "libz": "1.1.0", "worker": "2.0.0"}, {"api": "2.0.0", "libz": "2.0.0", "worker": "3.0.0"}), str(got))


def small_world(svc, rel_rows, scans, advisories, deps=("h1",), windows=None):
    """rel_rows [(eco, pkg, v, [(q, a, b)])]; scans {d: [(eco, pkg, v)]}; advisories [(id, eco, pkg, [(a, b)], sev)]."""
    reset_world(svc, list(deps), windows=windows)
    releases = {}
    for eco, pkg, v, req in rel_rows:
        s, js = rel(svc, eco, pkg, v, 0, requires=req)
        if s != 201:
            check(f"setup release {eco} {pkg} {v}", False, f"{s} {js}")
        releases.setdefault((eco, pkg), []).append((v, [((eco, q), {"introduced": a, "fixed": b}) for q, a, b in req]))
    for aid, eco, pkg, ranges, sev in advisories:
        adv(svc, aid, eco, pkg, ranges, sev, 0)
    running, open_exp = {}, {}
    for d, pk in scans.items():
        scan(svc, d, pk, 0)
        running[d] = {(e, p): v for e, p, v in pk}
        for aid, eco, pkg, ranges, sev in advisories:
            v = running[d].get((eco, pkg))
            rs = [{"introduced": a, "fixed": b} for a, b in ranges]
            if v is not None and any(within(eco, v, x) for x in rs):
                open_exp.setdefault(d, {}).setdefault((eco, pkg), []).extend(rs)
    return Rules(releases, {}), running, open_exp


def t_rule3(svc):
    P = "plain"
    cases = []
    # B: requirement on the upgraded package by a non-upgraded one; mend by moving the holder
    cases.append(("on-requirement: lib alone breaks app; app 2.0.0 needs lib >= 2.0.0",
                  [(P, "lib", "1.0.0", []), (P, "lib", "2.0.0", []), (P, "app", "1.0.0", [("lib", "1.0.0", "2.0.0")]),
                   (P, "app", "2.0.0", [("lib", "2.0.0", None)])],
                  {"h1": [(P, "app", "1.0.0"), (P, "lib", "1.0.0")]}, [("B1", P, "lib", [(None, "2.0.0")], 80)],
                  {1: [], 2: [("app", "2.0.0"), ("lib", "2.0.0")]}))
    # C: an already broken requirement between non-upgraded packages does not block an unrelated upgrade
    cases.append(("broken requirement between non-upgraded packages is not checked",
                  [(P, "y", "1.0.0", []), (P, "x", "1.0.0", [("y", "5.0.0", None)]), (P, "z", "1.0.0", []), (P, "z", "1.1.0", [])],
                  {"h1": [(P, "x", "1.0.0"), (P, "y", "1.0.0"), (P, "z", "1.0.0")]}, [("C1", P, "z", [(None, "1.1.0")], 80)],
                  {1: [("z", "1.1.0")]}))
    # D: an upgrade whose release requires an unrun package is never allowed
    cases.append(("upgrade requiring a package the deployment does not run is never allowed",
                  [(P, "p", "1.0.0", []), (P, "p", "2.0.0", [("ghost", None, None)])],
                  {"h1": [(P, "p", "1.0.0")]}, [("D1", P, "p", [(None, "2.0.0")], 80)], {1: [], 5: []}))
    # E: chain of three: c fix needs b, b needs a
    cases.append(("chain of three: c needs b moved, b needs a moved",
                  [(P, "c", "1.0.0", []), (P, "c", "2.0.0", []), (P, "b", "1.0.0", [("c", None, "2.0.0")]),
                   (P, "b", "2.0.0", [("c", "2.0.0", None)]), (P, "a", "1.0.0", [("b", None, "2.0.0")]), (P, "a", "2.0.0", [("b", "2.0.0", None)])],
                  {"h1": [(P, "a", "1.0.0"), (P, "b", "1.0.0"), (P, "c", "1.0.0")]}, [("E1", P, "c", [(None, "2.0.0")], 80)],
                  {2: [], 3: [("a", "2.0.0"), ("b", "2.0.0"), ("c", "2.0.0")]}))
    # F: of-requirement: the closer itself requires a newer dependency (dependency moves too)
    cases.append(("of-requirement: closer needs its dependency moved into range",
                  [(P, "dep", "1.0.0", []), (P, "dep", "1.5.0", []), (P, "top", "1.0.0", []), (P, "top", "1.1.0", [("dep", "1.5.0", None)])],
                  {"h1": [(P, "dep", "1.0.0"), (P, "top", "1.0.0")]}, [("F1", P, "top", [(None, "1.1.0")], 80)],
                  {1: ([], [("dep", "1.5.0")]), 2: [("dep", "1.5.0"), ("top", "1.1.0")]}))
    # G: the oldest closer breaks a requirement, a newer closer does not
    cases.append(("oldest closer breaks a requirement; a newer one holds",
                  [(P, "lib", "1.0.0", []), (P, "lib", "1.1.0", []), (P, "lib", "1.2.0", []), (P, "app", "1.0.0", [("lib", "1.2.0", None)])],
                  {"h1": [(P, "app", "1.0.0"), (P, "lib", "1.0.0")]}, [("G1", P, "lib", [(None, "1.1.0")], 80)],
                  {1: [("lib", "1.2.0")]}))
    # H: requirement that does not hold before (app requires lib >= 3) but upgrading lib must make it hold
    cases.append(("upgraded package must satisfy a requirement on it that was already broken",
                  [(P, "lib", "1.0.0", []), (P, "lib", "2.0.0", []), (P, "lib", "3.0.0", []), (P, "app", "1.0.0", [("lib", "3.0.0", None)])],
                  {"h1": [(P, "app", "1.0.0"), (P, "lib", "1.0.0")]}, [("H1", P, "lib", [(None, "2.0.0")], 80)],
                  {1: [("lib", "3.0.0")]}))
    for label, rows, scans, advisories, expected in cases:
        for slots, want in expected.items():
            rules, running, open_exp = small_world(svc, rows, scans, advisories)
            s, js = plan(svc, 1, slots)
            ups = check_plan(f"{label} ({slots} slots)", js, s, slots, 1, list(scans), rules, running, open_exp)
            if ups is not None:
                got = sorted((u["package"], u["version"]) for u in ups)
                alts = want if isinstance(want, tuple) else (want,)
                check(f"{label} ({slots} slots): plan is {' or '.join(map(str, alts))}", any(got == sorted(x) for x in alts), str(got))


def t_rule4(svc):
    """Sets and slots: heron (shared) and plain; upgrades already in the plan; frozen and unwindowed."""
    H, P = "heron", "plain"
    rows = [(H, "core", "1.0", []), (H, "core", "2.0", []), (H, "cli", "1.0", [("core", None, "2.0")]), (H, "cli", "2.0", [("core", "2.0", None)]),
            (P, "solo", "1.0.0", []), (P, "solo", "1.1.0", [])]
    scans = {d: [(H, "cli", "1.0"), (H, "core", "1.0"), (P, "solo", "1.0.0")] for d in ("h1", "h2", "h3")}
    advisories = [("R1", H, "core", [(None, "2.0")], 95), ("R2", P, "solo", [(None, "1.1.0")], 30)]
    windows = {"h3": [5]}  # day 1: h3 is not windowed
    for slots in (1, 2, 3, 4):
        rules, running, open_exp = small_world(svc, rows, scans, advisories, deps=("h1", "h2", "h3"), windows=windows)
        s, js = plan(svc, 1, slots)
        check_plan(f"heron pair shared over deployments plus plain singles ({slots} slots)", js, s, slots, 1, list(scans), rules, running,
                   open_exp, usable=lambda d: d != "h3")
    # frozen deployment is never in the plan; rule 4 does not count it
    rules, running, open_exp = small_world(svc, rows, scans, advisories, deps=("h1", "h2", "h3"))
    freeze(svc, "h2", 1, 1, 0)
    s, js = plan(svc, 1, 10)
    ups = check_plan("h2 frozen, 10 slots", js, s, 10, 1, list(scans), rules, running, open_exp, usable=lambda d: d != "h2")
    if ups is not None:
        check("h2 frozen: no upgrade of h2", all(u["deployment_id"] != "h2" for u in ups), str(ups))
    # yanked target cannot be part of a set
    rules, running, open_exp = small_world(svc, rows + [(H, "cli", "3.0", [("core", "2.0", None)])], {"h1": scans["h1"]}, advisories,
                                          deps=("h1",))
    yank(svc, H, "cli", "2.0.0", 0)
    rules.yanked[(H, "cli")] = ["2.0"]
    s, js = plan(svc, 1, 2)
    ups = check_plan("cli 2.0 yanked, 3.0 available (2 slots)", js, s, 2, 1, ["h1"], rules, running, open_exp)
    if ups is not None:
        check("cli 2.0 yanked: never an upgrade to cli 2.0", all(not (u["package"] == "cli" and same(H, u["version"], "2.0")) for u in ups), str(ups))


# ---- T-ASOFV: as_of validation and order (T-21, T-22) ---------------------------------------

def t_asofv(svc):
    reset_world(svc, ["d1", "d2"])
    rel(svc, None, "libz", "1.0.0", 0)
    scan(svc, "d1", [(None, "libz", "1.0.0")], 2)
    adv(svc, "A1", None, "libz", [(None, None)], 50, 4)
    bads = ["", "-1", "+1", " 1", "1 ", "1.0", "1e0", "abc", "0x1", "5", "99999999999999999999", "１", "٣", "1,2", "true"]
    for v in bads:
        for path, tok, extra in (("/exposures", OPS, {}), ("/summary", OPS, {}), ("/deployments/d1", OPS, {}), ("/exposures", T1, {})):
            expect(f"{path} as_of={v!r} -> 422", svc.get(path, tok, as_of=v, **extra), 422, "validation_failed")
    for v in ("0", "1", "3", "4"):
        for path in ("/exposures", "/summary", "/deployments/d1"):
            s, js = svc.get(path, OPS, as_of=v)
            check(f"{path} as_of={v} -> 200", s == 200, f"{s} {js}")
    s, js = svc.get("/summary", OPS, as_of="4")
    s2, js2 = svc.get("/summary", OPS)
    check("as_of = highest day answers the current summary", s == 200 and js == js2, f"{js} vs {js2}")
    # order
    expect("no token, bad as_of -> 401", svc.get("/summary", None, as_of="x"), 401, "unauthenticated")
    expect("team token on summary with bad as_of -> 403", svc.get("/summary", T1, as_of="x"), 403, "forbidden")
    expect("feed token on exposures with bad as_of -> 403", svc.get("/exposures", FEED, as_of="x"), 403, "forbidden")
    expect("unknown deployment_id with bad as_of -> 404", svc.get("/exposures", OPS, deployment_id="nope", as_of="x"), 404, "not_found")
    expect("another team's deployment_id with bad as_of -> 404", svc.get("/exposures", T1, deployment_id="d2", as_of="x"), 404, "not_found")
    expect("unknown deployment path with bad as_of -> 404", svc.get("/deployments/nope", OPS, as_of="x"), 404, "not_found")
    expect("another team's deployment path with bad as_of -> 404", svc.get("/deployments/d2", T1, as_of="x"), 404, "not_found")
    expect("feed on deployment with bad as_of -> 403", svc.get("/deployments/d1", FEED, as_of="x"), 403, "forbidden")
    expect("bad limit and good as_of -> 422", svc.get("/exposures", OPS, limit="0", as_of="1"), 422, "validation_failed")
    expect("bad after and good as_of -> 422", svc.get("/exposures", OPS, after="x", as_of="1"), 422, "validation_failed")
    expect("bad ecosystem and good as_of -> 422", svc.get("/exposures", OPS, ecosystem="x", as_of="1"), 422, "validation_failed")
    s, js = svc.get("/exposures", OPS, as_of="1", unknown="x")
    check("unknown params still ignored with as_of", s == 200, f"{s}")
    s, js = svc.get("/deployments/d1", OPS, as_of="1")
    check("deployment as of day 1 (before its first scan): last_scan_day null, no packages",
          s == 200 and js["deployment"]["last_scan_day"] is None and js["deployment"]["packages"] == [], f"{s} {js}")
    s, js = svc.get("/deployments/d1", T1, as_of="2")
    check("team reads its deployment as of day 2", s == 200 and js["deployment"]["last_scan_day"] == 2, f"{s} {js}")
    s, js = svc.get("/exposures", OPS, as_of="3")
    check("as of day 3 (advisory published day 4) no exposures", s == 200 and js == {"exposures": [], "has_more": False}, f"{js}")
    s, js = svc.get("/summary", OPS, as_of="0")
    check("summary as of 0: day 0, zeros", s == 200 and js == {"day": 0, "open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}, f"{js}")
    svc.reset()
    s, js = svc.get("/summary", OPS, as_of="0")
    check("after reset as_of=0 answers", s == 200 and js.get("day") == 0, f"{s} {js}")
    expect("after reset as_of=1 -> 422", svc.get("/summary", OPS, as_of="1"), 422, "validation_failed")


# ---- T-ASOFH: a hand-built history read back day by day (T-24..T-26) ---------------------------

def t_asofh(svc):
    reset_world(svc, ["d1", "d2"])
    W = "wren"
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        rel(svc, W, "libz", v, 0)
    rel(svc, W, "app", "1.0.0", 0, requires=[("libz", None, None)])
    steps = [
        (0, lambda: scan(svc, "d1", [(W, "libz", "1.0.0"), (W, "app", "1.0.0")], 0)),
        (1, lambda: adv(svc, "A1", W, "libz", [(None, "1.1.0")], 95, 1)),
        (2, lambda: svc.post("/advisories/A1/exploited", FEED, {"day": 2})),
        (3, lambda: scan(svc, "d1", [(W, "libz", "1.1.0")], 3)),
        (3, lambda: scan(svc, "d1", [(W, "libz", "1.0.0")], 3)),
        (5, lambda: svc.post("/deployments/d1/changes", OPS, {"day": 5, "criticality": 5, "windows": [2]})),
        (6, lambda: scan(svc, "d1", [(W, "libz", "1.0.0+b1"), (W, "app", "1.0.0")], 6)),
        (7, lambda: scan(svc, "d1", [(W, "libz", "2.0.0"), (W, "app", "1.0.0")], 7)),
        (7, lambda: scan(svc, "d1", [(W, "libz", "1.0.0"), (W, "app", "1.0.0")], 7)),
        (12, lambda: rel(svc, None, "late", "1.0.0", 12)),
    ]
    for day, fn in steps:
        s, js = fn()
        check(f"step on day {day} accepted", s in (200, 201), f"{s} {js}")

    def row(opened, fix, version, via, exploited, overdue):
        return [{"deployment_id": "d1", "advisory_id": "A1", "ecosystem": W, "package": "libz", "version": version, "via": via,
                 "opened_day": opened, "fix_by": fix, "exploited": exploited, "overdue": overdue}]
    want = {
        0: ([], 3, [2]), 1: (row(1, 8, "1.0.0", ["app"], False, False), 3, [2]),
        2: (row(1, 8, "1.0.0", ["app"], True, False), 3, [2]),
        3: (row(3, 10, "1.0.0", ["libz"], True, False), 3, [2]),
        4: (row(3, 10, "1.0.0", ["libz"], True, False), 3, [2]),
        5: (row(3, 10, "1.0.0", ["libz"], True, False), 5, [2]),
        6: (row(3, 10, "1.0.0+b1", ["app"], True, False), 5, [2]),
        7: (row(7, 14, "1.0.0", ["app"], True, False), 5, [2]),
        11: (row(7, 14, "1.0.0", ["app"], True, False), 5, [2]),
        12: (row(7, 14, "1.0.0", ["app"], True, False), 5, [2]),
    }
    labels = {0: "before the advisory", 1: "opened by publication", 2: "exploited from its day", 3: "closed and reopened the same day: new instance",
              5: "criticality change from its day", 6: "re-spelled version keeps the instance, via back to app",
              7: "closed and reopened on day 7", 11: "not yet overdue (fix_by 14)", 12: "current state"}
    for day, (rows, crit, _) in want.items():
        s, js = svc.get("/exposures", OPS, as_of=str(day))
        check(f"as of day {day} ({labels.get(day, '')}): exposures", s == 200 and js == {"exposures": rows, "has_more": False}, f"{s} {js}")
        risk = sum(crit * 95 * (10 if r["exploited"] else 1) * (5 if r["overdue"] else 1) for r in rows)
        s, js = svc.get("/summary", OPS, as_of=str(day))
        check(f"as of day {day}: summary", (s, js) == (200, {"day": day, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                                                             "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}), f"{s} {js}")
    s, js = svc.get("/deployments/d1", OPS, as_of="3")
    check("deployment as of day 3: the second scan of the day, last_scan_day 3, criticality 3",
          s == 200 and js["deployment"]["packages"] == [{"ecosystem": W, "package": "libz", "version": "1.0.0"}]
          and js["deployment"]["last_scan_day"] == 3 and js["deployment"]["criticality"] == 3 and js["deployment"]["windows"] == list(range(7)), f"{js}")
    s, js = svc.get("/deployments/d1", OPS, as_of="5")
    check("deployment as of day 5: criticality 5 and windows [2] from the change", s == 200 and js["deployment"]["criticality"] == 5
          and js["deployment"]["windows"] == [2] and js["deployment"]["last_scan_day"] == 3, f"{js}")
    s, js = svc.get("/deployments/d1", OPS, as_of="6")
    check("deployment as of day 6: re-spelled text as scanned", s == 200 and js["deployment"]["packages"][1]["version"] == "1.0.0+b1", f"{js}")
    s, js = svc.get("/deployments/d2", OPS, as_of="12")
    check("never-scanned deployment: last_scan_day null", s == 200 and js["deployment"]["last_scan_day"] is None, f"{js}")
    s, js = svc.get("/summary", OPS, as_of="16")
    check("as_of above the highest day (12) -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    # overdue: move the highest day past fix_by
    rel(svc, None, "later", "1.0.0", 15)
    s, js = svc.get("/exposures", OPS, as_of="15")
    check("as of day 15 overdue (15 > 14)", s == 200 and js["exposures"][0]["overdue"] is True, f"{js}")
    s, js = svc.get("/exposures", OPS, as_of="14")
    check("as of day 14 not overdue (14 = fix_by)", s == 200 and js["exposures"][0]["overdue"] is False, f"{js}")
    s, js = svc.get("/summary", OPS, as_of="15")
    check("summary as of 15: risk x10 x5", s == 200 and js["risk"] == 5 * 95 * 50 and js["overdue"] == 1, f"{js}")


# ---- T-ASOF: random histories against the probe's model (T-12, T-13, T-23..T-27, T-15..T-20) --

class History:
    """Drives a random quarter with requirements and keeps the probe's model of every day's end."""

    def __init__(self, svc, seed, n_deps=10, days=24, slot_choices=(0, 1, 2, 3, 4, 6, 30)):
        self.svc, self.rng, self.days = svc, random.Random(seed), days
        self.seed, self.slot_choices = seed, slot_choices
        rng = self.rng
        self.deps = {f"hd{i:02}": {"team_id": f"tm{i % 3}", "criticality": rng.randint(1, 5),
                                   "windows": sorted(rng.sample(range(7), rng.choice((1, 3, 7))))} for i in range(n_deps)}
        self.team_tok = {f"tm{i}": f"hist-{seed}-tm{i}" for i in range(3)}
        self.reset = {"teams": [{"team_id": t, "token": k} for t, k in self.team_tok.items()],
                      "deployments": [{"deployment_id": d, **x} for d, x in self.deps.items()],
                      "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        self.pkgs = [("plain", f"p{i}") for i in range(4)] + [("wren", f"w{i}") for i in range(4)] + [("heron", f"h{i}") for i in range(2)]
        self.releases = {p: [] for p in self.pkgs}
        self.yanked = {}
        self.rules = Rules(self.releases, self.yanked)
        self.cursor = {p: (1, 0) for p in self.pkgs}
        self.running = {d: {} for d in self.deps}
        self.scan_day = {d: None for d in self.deps}
        self.frozen = {}
        self.advisories = {}         # aid -> dict(eco, pkg, ranges, sev, exploited_day)
        self.open = {}               # (d, aid) -> dict(opened_day, fix_by, version)
        self.ends = {}               # day -> model snapshot
        self.violations, self.plans = [], 0
        self.recorded = []           # (key, path, token, body, answer)
        self.n_adv = 0
        self.highest = 0

    # -- requests --
    def send(self, path, tok, body, ok=(200, 201), record=False):
        key = f"h{self.seed}-{len(self.recorded)}-{self.rng.getrandbits(32)}"
        s, js = self.svc.post(path, tok, body, key=key)
        if record or self.rng.random() < 0.05:
            self.recorded.append((key, path, tok, body, (s, js)))
        if s in (200, 201):
            self.highest = max(self.highest, body["day"])
        return s, js

    def next_version(self, p):
        text, self.cursor[p] = S2._next(p[0], self.cursor[p], self.rng)
        return text

    def requires_for(self, p):
        rng = self.rng
        peers = [q for q in self.pkgs if q[0] == p[0] and q != p and self.releases[q]]
        out = []
        for q in rng.sample(peers, min(len(peers), rng.choice((0, 0, 1, 1, 2)))):
            vs = [t for t, _ in self.releases[q]]
            lo = None if rng.random() < 0.4 else S2._spell(q[0], rng.choice(vs), rng)
            hi = None
            if rng.random() < 0.6:
                hi = self.next_version_peek(q)
                if lo is not None and not older(q[0], lo, hi):
                    lo = None
            out.append((q, {"introduced": lo, "fixed": hi}))
        return out

    def next_version_peek(self, q):
        text, _ = S2._next(q[0], self.cursor[q], random.Random(self.rng.random()))
        return text

    def holding(self, d):
        found = {}
        for (e, p), v in self.running[d].items():
            for aid, a in self.advisories.items():
                if (a["eco"], a["pkg"]) == (e, p) and any(within(e, v, r) for r in a["ranges"]):
                    found[aid] = v
        return found

    def refresh(self, d, day):
        hold = self.holding(d)
        for key in [k for k in self.open if k[0] == d and k[1] not in hold]:
            del self.open[key]
        for aid, v in hold.items():
            if (d, aid) in self.open:
                self.open[(d, aid)]["version"] = v
            else:
                self.open[(d, aid)] = {"opened_day": day, "fix_by": fix_by(day, self.advisories[aid]["sev"]), "version": v}

    def usable(self, d, day):
        return day % 7 in self.deps[d]["windows"] and not any(a <= day <= b for a, b in self.frozen.get(d, ()))

    def snapshot(self, day):
        rows = []
        via = {d: tops(self.running[d], self.rules.needs) for d in self.deps}
        for (d, aid), e in sorted(self.open.items()):
            a = self.advisories[aid]
            rows.append({"deployment_id": d, "advisory_id": aid, "ecosystem": a["eco"], "package": a["pkg"],
                         "version": e["version"], "via": via[d][(a["eco"], a["pkg"])], "opened_day": e["opened_day"],
                         "fix_by": e["fix_by"], "exploited": a["exploited_day"] is not None and a["exploited_day"] <= day,
                         "overdue": day > e["fix_by"]})
        risk = 0
        for r in rows:
            w = self.deps[r["deployment_id"]]["criticality"] * self.advisories[r["advisory_id"]]["sev"]
            w *= 10 if r["exploited"] else 1
            w *= 5 if r["overdue"] else 1
            risk += w
        summary = {"day": day, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                   "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}
        deps = {d: {"deployment_id": d, "team_id": x["team_id"], "criticality": x["criticality"], "windows": list(x["windows"]),
                    "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(self.running[d].items())],
                    "last_scan_day": self.scan_day[d]} for d, x in self.deps.items()}
        return {"exposures": rows, "summary": summary, "deployments": deps}

    def run(self):
        rng, svc = self.rng, self.svc
        svc.reset(self.reset)
        plan_up = []
        for day in range(self.days):
            # releases with requirements (sometimes two releases the same day, sometimes a refused duplicate)
            for p in self.pkgs:
                if day == 0 or rng.random() < 0.3:
                    for _ in range(3 if day == 0 else 1):
                        text = self.next_version(p)
                        if self.releases[p] and not older(p[0], self.releases[p][-1][0], text):
                            continue
                        req = self.requires_for(p) if day > 0 or self.releases[p] else []
                        body = {"ecosystem": p[0], "package": p[1], "version": text, "day": day,
                                "requires": [{"package": q[1], "range": r} for q, r in req]}
                        s, js = self.send("/releases", FEED, body)
                        if s == 201:
                            self.releases[p].append((text, req))
                        else:
                            self.violations.append(f"release {p} {text}: {s} {js}")
            if day and rng.random() < 0.3:
                p = rng.choice(self.pkgs)
                s, js = self.send("/releases", FEED, {"ecosystem": p[0], "package": p[1], "version": self.releases[p][0][0], "day": day})
                if s != 409:
                    self.violations.append(f"duplicate release accepted: {s} {js}")
            # advisories
            for _ in range(rng.choice((0, 1, 1, 2))):
                p = rng.choice(self.pkgs)
                vs = [t for t, _ in self.releases[p]]
                i = rng.randrange(len(vs))
                lo = None if rng.random() < 0.3 else vs[i]
                hi = vs[i + 1] if i + 1 < len(vs) and rng.random() < 0.7 else None
                self.n_adv += 1
                aid = f"HA{self.n_adv:03}"
                ranges = [{"introduced": lo, "fixed": hi}]
                sev = rng.choice((10, 39, 40, 69, 70, 89, 90, 100))
                s, js = self.send("/advisories", FEED, {"advisory_id": aid, "ecosystem": p[0], "package": p[1], "ranges": ranges,
                                                        "severity": sev, "likelihood": rng.randint(0, 1000), "day": day})
                if s != 201:
                    self.violations.append(f"advisory {aid}: {s} {js}")
                    continue
                self.advisories[aid] = {"eco": p[0], "pkg": p[1], "ranges": ranges, "sev": sev, "exploited_day": None}
                for d in self.deps:
                    v = self.running[d].get(p)
                    if v is not None and any(within(p[0], v, r) for r in ranges) and (d, aid) not in self.open:
                        self.open[(d, aid)] = {"opened_day": day, "fix_by": fix_by(day, sev), "version": v}
            # exploited flags
            if self.advisories and rng.random() < 0.3:
                aid = rng.choice(sorted(self.advisories))
                s, js = self.send(f"/advisories/{aid}/exploited", FEED, {"day": day})
                if self.advisories[aid]["exploited_day"] is None:
                    if s == 200:
                        self.advisories[aid]["exploited_day"] = day
                    else:
                        self.violations.append(f"exploited {aid}: {s} {js}")
            # yanks
            if day and rng.random() < 0.2:
                p = rng.choice(self.pkgs)
                cands = [t for t, _ in self.releases[p][-3:] if not any(same(p[0], t, y) for y in self.yanked.get(p, ()))]
                if cands:
                    v = rng.choice(cands)
                    s, js = self.send("/yanks", FEED, {"ecosystem": p[0], "package": p[1], "version": v, "day": day})
                    if s == 200:
                        self.yanked.setdefault(p, []).append(v)
                    else:
                        self.violations.append(f"yank {p} {v}: {s} {js}")
            # freezes
            if rng.random() < 0.25:
                d = rng.choice(sorted(self.deps))
                start = day + rng.randint(0, 3)
                until = start + rng.randint(0, 3)
                s, js = self.send("/freezes", OPS, {"deployment_id": d, "from": start, "until": until, "day": day})
                if s == 201:
                    self.frozen.setdefault(d, []).append((start, until))
                else:
                    self.violations.append(f"freeze {d}: {s} {js}")
            # changes (criticality and windows)
            if rng.random() < 0.3:
                d = rng.choice(sorted(self.deps))
                body = {"day": day}
                if rng.random() < 0.6:
                    body["criticality"] = rng.randint(1, 5)
                if rng.random() < 0.6 or len(body) == 1:
                    body["windows"] = sorted(rng.sample(range(7), rng.choice((1, 3, 7))))
                s, js = self.send(f"/deployments/{d}/changes", OPS, body)
                if s == 200:
                    self.deps[d].update({k: v for k, v in body.items() if k != "day"})
                else:
                    self.violations.append(f"change {d}: {s} {js}")
            # token rotation (team)
            if rng.random() < 0.1:
                t = rng.choice(sorted(self.team_tok))
                new = f"hist-{self.seed}-{t}-{day}-{rng.getrandbits(20)}"
                s, js = self.send("/tokens", OPS, {"team_id": t, "token": new, "day": day})
                if s == 200:
                    self.team_tok[t] = new
            # scans: plan carried out, random changes, closes and reopens, same-day second scans
            changed = set()
            for u in plan_up:
                self.running[u["deployment_id"]][(u["ecosystem"], u["package"])] = S2._spell(u["ecosystem"], u["version"], rng)
                changed.add(u["deployment_id"])
            for d in self.deps:
                if rng.random() < (0.9 if day == 0 else 0.15):
                    for p in rng.sample(self.pkgs, rng.randint(1, 4)):
                        if rng.random() < 0.1 and p in self.running[d]:
                            del self.running[d][p]
                        else:
                            self.running[d][p] = S2._spell(p[0], rng.choice(self.releases[p])[0], rng)
                    changed.add(d)
            for d in sorted(changed):
                for again in range(2 if rng.random() < 0.15 else 1):
                    if again:
                        p = rng.choice(self.pkgs)
                        self.running[d][p] = S2._spell(p[0], rng.choice(self.releases[p])[0], rng)
                    body = {"day": day, "packages": [{"ecosystem": e, "package": n, "version": v} for (e, n), v in sorted(self.running[d].items())]}
                    s, js = self.send(f"/deployments/{d}/scans", SCAN, body)
                    if s != 200:
                        self.violations.append(f"scan {d}: {s} {js}")
                        continue
                    self.scan_day[d] = day
                    self.refresh(d, day)
            if rng.random() < 0.2:          # refused scan: unknown release, nothing changes
                d = rng.choice(sorted(self.deps))
                s, js = self.send(f"/deployments/{d}/scans", SCAN, {"day": day, "packages": [{"package": "never-released", "version": "1.0.0"}]})
                if s != 409:
                    self.violations.append(f"unknown release scan: {s} {js}")
            if day and rng.random() < 0.2:  # refused stale request
                s, js = self.send("/releases", FEED, {"package": "stale-pkg", "version": "1.0.0", "day": day - 1})
                if s != 409:
                    self.violations.append(f"stale request: {s} {js}")
            # plan
            slots = rng.choice(self.slot_choices)
            open_exp = {}
            for (d, aid) in self.open:
                a = self.advisories[aid]
                open_exp.setdefault(d, {}).setdefault((a["eco"], a["pkg"]), []).extend(a["ranges"])
            s, js = self.send("/plans", OPS, {"day": day, "slots": slots}, record=True)
            self.plans += 1
            if s != 201:
                self.violations.append(f"day {day}: plan {s} {js}")
                plan_up = []
            else:
                bad = rule_violations3(js["plan"], slots, day, lambda d: self.usable(d, day), self.running, self.rules, open_exp)
                self.violations += [f"seed {self.seed} day {day}: {b}" for b in bad]
                plan_up = js["plan"]["upgrades"] if not bad else []
            self.ends[day] = self.snapshot(day)
        return self

    # -- reads of the past --
    def compare_past(self, label, days=None, deep=True):
        svc, wrong = self.svc, []
        team_of = {d: x["team_id"] for d, x in self.deps.items()}
        for day in (days if days is not None else sorted(self.ends)):
            want = self.ends[day]
            limit = self.rng.choice((1, 7, 500)) if deep else 500
            try:
                got = all_exposures(svc, limit=limit, as_of=str(day))
            except AssertionError as e:
                wrong.append(f"day {day}: {e}")
                continue
            if got != want["exposures"]:
                extra = [r for r in got if r not in want["exposures"]][:2]
                missing = [r for r in want["exposures"] if r not in got][:2]
                wrong.append(f"day {day}: exposures differ ({len(got)} vs {len(want['exposures'])}); got-only {extra}; model-only {missing}")
            s, js = svc.get("/summary", OPS, as_of=str(day))
            if (s, js) != (200, want["summary"]):
                wrong.append(f"day {day}: summary {s} {js} vs {want['summary']}")
            if not deep:
                continue
            for d in sorted(self.deps):
                s, js = svc.get(f"/deployments/{d}", OPS, as_of=str(day))
                if (s, js) != (200, {"deployment": want["deployments"][d]}):
                    wrong.append(f"day {day}: deployment {d} {s} {js} vs {want['deployments'][d]}")
            eco = self.rng.choice(("plain", "wren", "heron"))
            s, js = svc.get("/exposures", OPS, as_of=str(day), ecosystem=eco, limit=500)
            if s != 200 or js["exposures"] != [r for r in want["exposures"] if r["ecosystem"] == eco]:
                wrong.append(f"day {day}: ecosystem={eco} filter differs")
            d = self.rng.choice(sorted(self.deps))
            s, js = svc.get("/exposures", self.team_tok[team_of[d]], as_of=str(day), deployment_id=d, limit=500)
            if s != 200 or js["exposures"] != [r for r in want["exposures"] if r["deployment_id"] == d]:
                wrong.append(f"day {day}: team read of {d} differs ({s})")
            t = self.rng.choice(sorted(self.team_tok))
            s, js = svc.get("/exposures", self.team_tok[t], as_of=str(day), limit=500)
            if s != 200 or js["exposures"] != [r for r in want["exposures"] if team_of[r["deployment_id"]] == t]:
                wrong.append(f"day {day}: team {t} visibility differs ({s})")
        check(f"{label}: every as_of read (exposures with via, summary, deployments, filters, teams) equals the model on {len(days or self.ends)} days",
              not wrong, "; ".join(wrong[:3]))
        return not wrong


def t_asof(svc, seeds=(31, 32, 33)):
    for seed in seeds:
        h = History(svc, seed).run()
        check(f"seed {seed}: every request accepted as modelled; rules 3/4 (sets, slots), freezes, yanks on {h.plans} plans",
              not h.violations, "; ".join(h.violations[:4]))
        h.compare_past(f"seed {seed}")
        s, js = svc.get("/summary", OPS)
        check(f"seed {seed}: current summary equals the model's last day", (s, js) == (200, h.ends[max(h.ends)]["summary"]), f"{js}")
        cur = all_exposures(svc)
        check(f"seed {seed}: current exposures (with via) equal the model's last day", cur == h.ends[max(h.ends)]["exposures"])
        expect(f"seed {seed}: as_of above the highest day -> 422", svc.get("/summary", OPS, as_of=str(h.highest + 1)), 422, "validation_failed")


def t_dur3(svc, container):
    if not container:
        check("skipped (no --container)", False, "T-DUR3 needs --container")
        return
    h = History(svc, 41, days=18).run()
    check("history built", not h.violations, "; ".join(h.violations[:3]))
    s, doc_before = svc.get("/_test/export")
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
    h.compare_past("after hard kill")
    for key, path, tok, body, answer in h.recorded:
        if svc.post(path, tok, body, key=key) != answer:
            check(f"after hard kill key {key} ({path}) replays", False, str(answer)[:150])
            break
    else:
        check(f"after hard kill all {len(h.recorded)} sampled keys (incl. every plan) replay their first answer", True)
    s, doc_after = svc.get("/_test/export")
    check("export after hard kill equals the export before", doc_after == doc_before)


def t_xfer3(svc):
    h = History(svc, 51, days=18).run()
    check("history built", not h.violations, "; ".join(h.violations[:3]))
    s, doc = svc.get("/_test/export")
    check("export 200", s == 200)
    svc.reset()
    expect("after reset as_of=5 -> 422 (history gone)", svc.get("/summary", OPS, as_of="5"), 422, "validation_failed")
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("import 204", s == 204, f"{s} {js}")
    s, doc2 = svc.get("/_test/export")
    check("stage-3 document round-trips exactly", doc2 == doc)
    h.compare_past("after export/import")
    for key, path, tok, body, answer in h.recorded:
        if svc.post(path, tok, body, key=key) != answer:
            check(f"after import key {key} ({path}) replays", False, str(answer)[:150])
            break
    else:
        check(f"after import all {len(h.recorded)} sampled keys replay", True)
    # determinism: export, plan, import, same plan
    day = h.highest + 1
    s, doc3 = svc.get("/_test/export")
    first = plan(svc, day, 4)
    svc.call("POST", "/_test/import", body=doc3)
    again = plan(svc, day, 4)
    check("same state, same plan request -> same plan (export/import)", first == again and first[0] == 201, f"{first} vs {again}")
    # tampering the history is refused and changes nothing
    snap = svc.get("/summary", OPS, as_of="3")
    text = json.dumps(doc3)
    for old, new in (('"day": 3', '"day": 2'), ('"criticality": 1', '"criticality": 2')):
        if old in text:
            s, js = svc.call("POST", "/_test/import", raw=text.replace(old, new, 1))
            check(f"tampered stage-3 export ({old} -> {new}) -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    check("refused imports changed nothing (as_of 3 summary)", svc.get("/summary", OPS, as_of="3") == snap)


# ---- T-S2IMPORT / T-S1IMPORT (T-29..T-31) -----------------------------------------------------

S2_STEPS = [
    ("s2i-1", "/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}),
    ("s2i-2", "/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0}),
    ("s2i-3", "/releases", FEED, {"ecosystem": "wren", "package": "api", "version": "1.0.0", "day": 0}),
    ("s2i-4", "/releases", FEED, {"package": "libz", "version": "1.0.0", "day": 1}),
    ("s2i-5", "/releases", FEED, {"ecosystem": "heron", "package": "hz", "version": "1.0", "day": 1}),
    ("s2i-6", "/releases", FEED, {"ecosystem": "heron", "package": "hz", "version": "2.0", "day": 1}),
    ("s2i-7", "/deployments/d1/scans", SCAN, {"day": 2, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0+b"},
                                                                      {"ecosystem": "wren", "package": "api", "version": "1.0.0"},
                                                                      {"package": "libz", "version": "1.0.0"}]}),
    ("s2i-8", "/deployments/d2/scans", SCAN, {"day": 2, "packages": [{"ecosystem": "heron", "package": "hz", "version": "1"}]}),
    ("s2i-9", "/advisories", FEED, {"advisory_id": "W1", "ecosystem": "wren", "package": "libz",
                                    "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 95, "likelihood": 5, "day": 3}),
    ("s2i-10", "/advisories", FEED, {"advisory_id": "H1", "ecosystem": "heron", "package": "hz",
                                     "ranges": [{"introduced": None, "fixed": "2.0"}], "severity": 50, "likelihood": 5, "day": 4}),
    ("s2i-11", "/advisories/W1/exploited", FEED, {"day": 5}),
    ("s2i-12", "/yanks", FEED, {"ecosystem": "heron", "package": "hz", "version": "2", "day": 5}),
    ("s2i-13", "/freezes", OPS, {"deployment_id": "d2", "from": 6, "until": 9, "day": 5}),
    ("s2i-14", "/deployments/d1/changes", OPS, {"day": 6, "criticality": 5}),
    ("s2i-15", "/tokens", OPS, {"team_id": "t1", "token": "t1-s2-new", "day": 6}),
    ("s2i-16", "/plans", OPS, {"day": 7, "slots": 3}),
    ("s2i-17", "/releases", FEED, {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 7}),
    ("s2i-18", "/releases", FEED, {"package": "late", "version": "1.0.0", "day": 3}),
    ("s2i-19", "/deployments/d3/scans", SCAN, {"day": 8, "packages": [{"ecosystem": "crane", "package": "cz", "version": "1.0-1"}]}),
]


def raw_post(svc, path, tok, body, key):
    r = svc.h.post(path, content=json.dumps(body), headers={"Authorization": f"Bearer {tok}", "Idempotency-Key": key,
                                                            "Content-Type": "application/json"})
    return r.status_code, r.content


def t_s2import(svc, s2_url):
    if not s2_url:
        check("skipped (no --s2-url)", False, "T-S2IMPORT needs the frozen stage-2 service")
        return
    two = Svc(s2_url)
    two.reset()
    for key, path, tok, body in S2_STEPS:
        raw_post(two, path, tok, body, key)
    raw = {key: raw_post(two, path, tok, body, key) for key, path, tok, body in S2_STEPS}
    check("stage-2 world: the last scan is refused (unknown release) and the stale release too",
          raw["s2i-19"][0] == 409 and raw["s2i-18"][0] == 409 and raw["s2i-17"][0] == 409, str({k: v[0] for k, v in raw.items()}))
    snap2 = {"summary": two.get("/summary", OPS), "exposures": S1.exposures(two)}
    for d in ("d1", "d2", "d3"):
        snap2[d] = two.get(f"/deployments/{d}", OPS)
    s, doc = two.get("/_test/export")
    check("stage-2 export 200", s == 200 and isinstance(doc, dict), str(s))
    svc.reset()
    before = (svc.get("/summary", OPS), all_exposures(svc))
    text = json.dumps(doc)
    tampered = text.replace('"t1-s2-new"', '"t1-s2-neW"', 1)
    s, js = svc.call("POST", "/_test/import", raw=tampered)
    check("tampered stage-2 document -> 422", tampered != text and err((s, js), 422, "validation_failed"), f"{s} {js}")
    unsigned = {k: v for k, v in doc.items() if k.lower() not in ("mac", "signature", "sig", "hmac")}
    s, js = svc.call("POST", "/_test/import", body=unsigned)
    check("stage-2 document without its signature -> 422", unsigned != doc and err((s, js), 422, "validation_failed"), f"{s} {js} keys={list(doc)}")
    check("refused imports changed nothing", (svc.get("/summary", OPS), all_exposures(svc)) == before)
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("stage-2 export imported -> 204", s == 204, f"{s} {js}")
    for key, path, tok, body in S2_STEPS:
        got = raw_post(svc, path, tok, body, key)
        check(f"replay of stage-2 key {key} ({path}) byte-identical", got == raw[key], f"{got[0]} {got[1][:160]!r} vs {raw[key][0]} {raw[key][1][:160]!r}")
    s, js = svc.get("/summary", OPS)
    check("summary carried over", (s, js) == snap2["summary"], f"{js} vs {snap2['summary']}")
    rows = all_exposures(svc)
    check("exposures carried over (opened_day, fix_by, exploited) with via added",
          [{k: v for k, v in r.items() if k != "via"} for r in rows] == snap2["exposures"] and all(list(r) == EXP_KEYS for r in rows),
          f"{rows} vs {snap2['exposures']}")
    check("imported releases require nothing: every package is its own top",
          all(r["via"] == [r["package"]] for r in rows), str([(r["package"], r["via"]) for r in rows]))
    for d in ("d1", "d2", "d3"):
        check(f"deployment {d} carried over", svc.get(f"/deployments/{d}", OPS) == snap2[d], f"{svc.get(f'/deployments/{d}', OPS)} vs {snap2[d]}")
    high = 7
    expect("as_of below the document's highest day (6) -> 422", svc.get("/summary", OPS, as_of=str(high - 1)), 422, "validation_failed")
    expect("as_of 0 -> 422", svc.get("/exposures", OPS, as_of="0"), 422, "validation_failed")
    expect("deployment as_of below floor -> 422", svc.get("/deployments/d1", OPS, as_of="3"), 422, "validation_failed")
    s, js = svc.get("/summary", OPS, as_of=str(high))
    check("as_of = the document's highest day answers the current state", (s, js) == snap2["summary"], f"{s} {js}")
    s, js = svc.get("/exposures", OPS, as_of=str(high), limit="500")
    check("exposures as_of the floor equal the current ones", s == 200 and js["exposures"] == rows, f"{s}")
    expect("highest day carried over (release on day 6 -> stale)", rel(svc, None, "libq", "1.0.0", 6), 409, "stale_time")
    expect("retired team token 401", svc.get("/deployments/d1", T1), 401, "unauthenticated")
    expect("yank carried over (already_yanked)", yank(svc, "heron", "hz", "2.0", 7), 409, "already_yanked")
    expect("plan of day 7 exists", plan(svc, 7, 1), 409, "already_planned")
    s, js = rel(svc, "wren", "api", "2.0.0", 8, requires=[("libz", "1.1.0", None)])
    check("new request answers in stage-3 format", s == 201 and js["release"]["requires"] == [
        {"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}], f"{s} {js}")
    s, js = plan(svc, 8, 5)
    check("quarter continues: plan day 8 -> 201, no d2 (frozen 6..9), nothing to yanked hz 2.0",
          s == 201 and all(u["deployment_id"] != "d2" for u in js["plan"]["upgrades"]), f"{s} {js}")
    s, js = svc.get("/summary", OPS, as_of="8")
    check("as_of the new day answers", s == 200 and js["day"] == 8, f"{s} {js}")
    s, js = svc.get("/summary", OPS, as_of="7")
    check("as_of the floor still answers after new requests", s == 200 and js["day"] == 7, f"{s} {js}")
    s, doc3 = svc.get("/_test/export")
    svc.reset()
    s2, _ = svc.call("POST", "/_test/import", body=doc3)
    check("stage-3 export after a stage-2 import re-imports", s == 200 and s2 == 204)
    expect("the floor travels in the stage-3 document (as_of 6 -> 422)", svc.get("/summary", OPS, as_of="6"), 422, "validation_failed")
    got = raw_post(svc, S2_STEPS[0][1], S2_STEPS[0][2], S2_STEPS[0][3], S2_STEPS[0][0])
    check("stage-2 key still byte-identical after the stage-3 round trip", got == raw[S2_STEPS[0][0]])
    svc.reset()
    s, js = svc.get("/summary", OPS, as_of="0")
    check("after reset the floor is 0", s == 200, f"{s} {js}")


def t_s1import(svc, s1_url):
    if not s1_url:
        check("skipped (no --s1-url)", False, "T-S1IMPORT needs the frozen stage-1 service")
        return
    one = S1.Svc(s1_url)
    recorded = S1.durable_world(one)
    raw = {key: raw_post(one, path, tok, body, key) for key, path, tok, body, _ in recorded}
    high = max(body["day"] for _, _, _, body, (s, _) in recorded if s in (200, 201))
    s, doc = one.get("/_test/export")
    svc.reset()
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("stage-1 export imported -> 204", s == 204, f"{s} {js}")
    for key, path, tok, body, _ in recorded:
        got = raw_post(svc, path, tok, body, key)
        check(f"replay of stage-1 key {key} byte-identical", got == raw[key], f"{got[1][:120]!r} vs {raw[key][1][:120]!r}")
    rows = all_exposures(svc)
    check("stage-1 exposures plain with via = own package", all(r["ecosystem"] == "plain" and r["via"] == [r["package"]] for r in rows), str(rows[:2]))
    if high > 0:
        expect(f"as_of below the stage-1 document's highest day ({high}) -> 422", svc.get("/summary", OPS, as_of=str(high - 1)), 422, "validation_failed")
    s, js = svc.get("/summary", OPS, as_of=str(high))
    check(f"as_of {high} (floor) answers", s == 200 and js["day"] == high, f"{s} {js}")
    s, js = rel(svc, None, "libz", "7.0.0", high, requires=[("other", None, None)])
    check("new release after a stage-1 import carries requires", s == 201 and js["release"]["requires"] == [{"package": "other", "range": {"introduced": None, "fixed": None}}], f"{s} {js}")


# ---- T-ASOFLOAD: as_of reads at full volume with 50 in flight (T-28) ---------------------------

def t_asofload(svc):
    sys.path.insert(0, "/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test")
    import world_3 as w  # noqa: E402
    q = w.make_quarter(606, profile="standard", **w.largest("standard"))
    http = w.Http(svc.url)
    world = w.World(q, http, 3)
    world.play()
    check(f"606 largest standard played (slowest {http.slowest:.3f} s)", http.slowest < 0.5, f"{http.slowest}")
    days = sorted(world.ends)
    deps = sorted(world.deployments)
    rng = random.Random(7)
    jobs = []
    for _ in range(400):
        day = rng.choice(days)
        kind = rng.random()
        if kind < 0.4:
            jobs.append(("/exposures", {"as_of": day, "limit": 500}))
        elif kind < 0.6:
            jobs.append(("/summary", {"as_of": day}))
        else:
            jobs.append((f"/deployments/{rng.choice(deps)}", {"as_of": day}))

    def one(job):
        with httpx.Client(base_url=svc.url, timeout=5) as c:
            t = time.monotonic()
            r = c.get(job[0], params=job[1], headers={"Authorization": f"Bearer {world.ops}"})
            return time.monotonic() - t, r.status_code
    with concurrent.futures.ThreadPoolExecutor(50) as ex:
        res = list(ex.map(one, jobs))
    slow = max(t for t, _ in res)
    check(f"400 as_of reads with 50 in flight all 200, slowest {slow:.3f} s < 0.5 s", all(s == 200 for _, s in res) and slow < 0.5,
          f"slowest {slow:.3f}, statuses {sorted({s for _, s in res})}")
    for day in rng.sample(days, 5):
        want = world.rows_at(day)
        got = all_exposures(svc, token=world.ops, as_of=str(day))
        got = [{k: r.get(k) for k in want[0]} for r in got] if want else got
        check(f"606 as of day {day}: {len(want)} exposures equal the world's", got == want)


PROBES = {"T-REQV": t_reqv, "T-REQREC": t_reqrec, "T-REQIDEM": t_reqidem, "T-VIA": t_via, "T-EXAMPLE": t_example,
          "T-RULE3": t_rule3, "T-RULE4": t_rule4, "T-ASOFV": t_asofv, "T-ASOFH": t_asofh, "T-ASOF": t_asof, "T-XFER3": t_xfer3}
SPECIAL = ["T-DUR3", "T-S2IMPORT", "T-S1IMPORT", "T-ASOFLOAD"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--container")
    ap.add_argument("--s1-url")
    ap.add_argument("--s2-url")
    ap.add_argument("--only")
    ap.add_argument("--skip", default="")
    ap.add_argument("--no-regression", action="store_true")
    a = ap.parse_args()
    svc, strip, plain = Svc(a.url), Strip3Svc(a.url), PlainStrip3Svc(a.url)
    regression = [] if a.no_regression else list(S2.PROBES) + list(S2.S1_SET)
    names = a.only.split(",") if a.only else list(PROBES) + SPECIAL + regression
    names = [n for n in names if n not in a.skip.split(",")]
    for name in names:
        CURRENT[0] = name
        try:
            if name == "T-DUR3":
                t_dur3(svc, a.container)
            elif name == "T-S2IMPORT":
                t_s2import(svc, a.s2_url)
            elif name == "T-S1IMPORT":
                t_s1import(svc, a.s1_url)
            elif name == "T-ASOFLOAD":
                t_asofload(svc)
            elif name in PROBES:
                PROBES[name](svc)
            elif name == "Q-DUR":
                S2.q_durability(strip, a.container)
            elif name == "Q-S1IMPORT":
                S2.q_s1import(strip, a.s1_url)
            elif name == "P-DUR":
                S1.p_durability(plain, a.container)
            elif name in S2.PROBES:
                S2.PROBES[name](strip)
            else:
                S1.PROBES[name](plain)
        except Exception as e:  # noqa: BLE001
            import traceback
            traceback.print_exc()
            check("probe crashed", False, f"{type(e).__name__}: {e}"[:300])
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    for name, _, detail in failed:
        print(f"FAILED {name}: {detail}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
