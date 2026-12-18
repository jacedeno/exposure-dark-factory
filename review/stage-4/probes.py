"""Inspector probes for stage 4, written from spec-stage-4.md (with stages 1-3) and the brief's
decisions D-75..D-98.

    python probes.py URL [--container NAME] [--s1-url URL] [--s2-url URL] [--s3-url URL]
                         [--only U-X,T-Y] [--skip ...] [--no-regression]

Run with the buildathon venv's python (httpx). Two sets:

* U-… stage-4 probes (this file).
* T-…, Q-…, P-… the stage-3 probe set (`review/stage-3/probes.py`, which carries the stage-2 and
  stage-1 sets), re-run as regression through clients that check and then remove the fields stage 4
  adds: `amended_day`/`withdrawn_day` on advisory records (must be the last two keys and `null`:
  those probes never amend or withdraw) and `accepted_until` on exposure records (last key, `null`:
  those probes never accept). Expectations stage 4 changes are replaced, listed in REPLACED.

The expectations of U-HIST come from the probe's own timeline model (History4): every accepted
request is an event at its moment (day, acceptance order); a read replays the events of the known
prefix in moment order and recomputes, after each event, whether each affected (deployment,
advisory) pair holds, from the deployment's last scan and the advisory's last revision. It shares
no code with the inspector's baseline-4. The version oracle is the inspector's spec-derived `ver`.
With --container, U-DUR4 hard-kills that container and starts it again. --s1-url / --s2-url /
--s3-url: running frozen stage-1 (9c7d37c6), stage-2 (dc78c437) and stage-3 (50c1d101) services.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import importlib.util
import json
import os
import random
import subprocess
import sys
import time

import httpx

HERE = os.path.dirname(os.path.abspath(__file__))
TEST = "/home/geekendzone/repos/starfield-buildathon-2026/challenges/exposure/test"


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


S3 = _load("s3probes", os.path.join(HERE, "..", "stage-3", "probes.py"))
S2, S1 = S3.S2, S3.S1
FEED, SCAN, OPS, T1, T2 = S1.FEED, S1.SCAN, S1.OPS, S1.T1, S1.T2
check, err, CURRENT, RESULTS = S1.check, S1.err, S1.CURRENT, S1.RESULTS
vkey, older, same, within, tops, Rules = S3.vkey, S3.older, S3.same, S3.within, S3.tops, S3.Rules
rule_violations3, raw_post, rel = S3.rule_violations3, S3.raw_post, S3.rel
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
LATE = 14
EXP_KEYS = ["deployment_id", "advisory_id", "ecosystem", "package", "version", "via", "opened_day",
            "fix_by", "exploited", "overdue", "accepted_until"]
ADV_KEYS = ["advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood", "published_day",
            "exploited_day", "amended_day", "withdrawn_day"]


def fix_by(day, sev):
    return day + next(n for floor, n in BANDS if sev >= floor)


# ---- expectations stage 4 replaces in the carried probe sets ----------------------------------

REPLACED = {
    # §3 / D-84: a scan may be up to 14 days below the highest day; this one (day 1, highest 5) is
    # now judged on its state: the version was never released.
    "scan of unreleased version at stale day -> stale_time (D-2)": (409, "unknown_release"),
}
_orig_expect = S1.expect


def expect(name, resp, status, code=None):
    if name in REPLACED:
        status, code = REPLACED[name]
        name = f"{name} [stage 4: {status} {code}]"
    return _orig_expect(name, resp, status, code)


S1.expect = S2.expect = S3.expect = expect


# ---- regression clients: check and remove the stage-4 fields -----------------------------------

def strip4(node, path):
    if isinstance(node, list):
        return [strip4(x, path) for x in node]
    if not isinstance(node, dict):
        return node
    out = {k: strip4(v, path) for k, v in node.items()}
    if "advisory_id" in out and "published_day" in out and "likelihood" in out:
        keys = list(out)
        if keys[-2:] != ["amended_day", "withdrawn_day"] or out["amended_day"] is not None \
                or out["withdrawn_day"] is not None:
            check(f"U-REG advisory record ends with amended_day, withdrawn_day null ({path})", False, str(out)[:200])
        out = {a: b for a, b in out.items() if a not in ("amended_day", "withdrawn_day")}
    elif "advisory_id" in out and "opened_day" in out and "deployment_id" in out:
        keys = list(out)
        if not keys or keys[-1] != "accepted_until" or out["accepted_until"] is not None:
            check(f"U-REG exposure record ends with accepted_until null ({path})", False, str(out)[:200])
        out = {a: b for a, b in out.items() if a != "accepted_until"}
    return out


_orig_call = S1.Svc.call
DELIVERY = [None]        # the URL of the service under review: only its answers are stripped


def _call(self, method, path, token=None, body=None, key="auto", raw=None, params=None, headers=None):
    s, js = _orig_call(self, method, path, token, body, key, raw, params, headers)
    if getattr(self, "raw4", False) or path.startswith("/_test") or self.url != DELIVERY[0]:
        return s, js
    return s, strip4(js, path)


S1.Svc.call = _call


class Svc(S1.Svc):
    """The stage-4 client: answers as sent."""
    raw4 = True


# ---- helpers ----------------------------------------------------------------------------------

def P(v):
    return [("plain", "libz", v)]


def scan(svc, dep, pkgs, day, key="auto"):
    """pkgs: [(eco, pkg, version)] or a version text of plain libz."""
    return S2.scan(svc, dep, P(pkgs) if isinstance(pkgs, str) else pkgs, day, key=key)


def adv(svc, aid, ranges, sev, day, eco="plain", pkg="libz", key="auto"):
    return S2.adv(svc, aid, eco, pkg, ranges, sev, day, key=key)


def amend(svc, aid, body, tok=FEED, key="auto"):
    return svc.post(f"/advisories/{aid}/amendments", tok, body, key=key)


def withdraw(svc, aid, day, tok=FEED, key="auto", body=None):
    return svc.post(f"/advisories/{aid}/withdrawal", tok, body if body is not None else {"day": day}, key=key)


def flag(svc, aid, day, since=None, tok=FEED, key="auto", body=None):
    if body is None:
        body = {"day": day} if since is None else {"day": day, "since": since}
    return svc.post(f"/advisories/{aid}/exploited", tok, body, key=key)


def accept(svc, d, aid, until, day, tok=OPS, key="auto", body=None):
    return svc.post("/acceptances", tok, body if body is not None else
                    {"deployment_id": d, "advisory_id": aid, "until": until, "day": day}, key=key)


def plan(svc, day, slots, key="auto"):
    return svc.post("/plans", OPS, {"day": day, "slots": slots}, key=key)


def exps(svc, token=OPS, **params):
    return S3.all_exposures(svc, token, **{k: str(v) for k, v in params.items()})


def one(svc, d, aid, **params):
    rows = [r for r in exps(svc, deployment_id=d, **params) if r["advisory_id"] == aid]
    return rows[0] if rows else None


def summary(svc, **params):
    s, js = svc.get("/summary", OPS, **{k: str(v) for k, v in params.items()})
    return js if s == 200 else (s, js)


def libz(svc, versions=("1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "2.0.0"), pkg="libz", eco=None):
    for v in versions:
        rel(svc, eco, pkg, v, 0)


def world(svc, deps, windows=None, crit=None):
    S3.reset_world(svc, deps, windows, crit)


def adv_record(aid, ranges, sev, published, exploited=None, amended=None, withdrawn=None, eco="plain", pkg="libz", lik=10):
    return {"advisory_id": aid, "ecosystem": eco, "package": pkg,
            "ranges": [{"introduced": a, "fixed": b} for a, b in ranges], "severity": sev, "likelihood": lik,
            "published_day": published, "exploited_day": exploited, "amended_day": amended, "withdrawn_day": withdrawn}


def keys_ok(label, rows, keys=EXP_KEYS):
    bad = [list(r) for r in rows if list(r) != keys]
    return check(f"{label}: exposure record keys exactly {keys[-3:]}… in order", not bad, str(bad[:1]))


# ---- the probe's own model of the timeline -----------------------------------------------------

class History4:
    """Drives a random quarter with amendments, withdrawals, late flags, late scans (some superseded,
    some refused), acceptances and plans whose upgrades sometimes are not carried out, and keeps
    every accepted request as an event (day, seq, kind, data) for the timeline model."""

    def __init__(self, svc, seed, n_deps=9, days=30, slot_choices=(0, 1, 2, 3, 5, 30)):
        self.svc, self.seed, self.days = svc, seed, days
        self.rng = rng = random.Random(seed)
        self.slot_choices = slot_choices
        self.deps = {f"vd{i:02}": {"team_id": f"vt{i % 3}", "criticality": rng.randint(1, 5),
                                   "windows": sorted(rng.sample(range(7), rng.choice((1, 3, 7))))} for i in range(n_deps)}
        self.crit0 = {d: x["criticality"] for d, x in self.deps.items()}
        self.windows0 = {d: list(x["windows"]) for d, x in self.deps.items()}
        self.team_tok = {f"vt{i}": f"h4-{seed}-vt{i}" for i in range(3)}
        self.reset = {"teams": [{"team_id": t, "token": k} for t, k in self.team_tok.items()],
                      "deployments": [{"deployment_id": d, **x} for d, x in self.deps.items()],
                      "feed_token": FEED, "scanner_token": SCAN, "ops_token": OPS}
        self.pkgs = [("plain", f"p{i}") for i in range(3)] + [("wren", f"w{i}") for i in range(3)] + [("heron", "h0")]
        self.releases = {p: [] for p in self.pkgs}
        self.yanked = {}
        self.rules = Rules(self.releases, self.yanked)
        self.cursor = {p: (1, 0) for p in self.pkgs}
        self.truth = {d: {} for d in self.deps}       # what each deployment really runs
        self.frozen = {}
        self.adv = {}            # aid -> {eco, pkg, published, withdrawn: bool, flagged: bool}
        self.events = []         # (day, seq, kind, data)
        self.seq = 0
        self.highest = 0
        self.violations = []
        self.recorded = []       # (key, path, token, body, answer)
        self.pending = []        # late reports: (deliver day, deployment, day, packages)
        self.plans = 0
        self.cache = {}
        self.stats = {}

    # -- requests --
    def send(self, path, tok, body, want, kind=None, data=None, record=False):
        """want: the status (int) or (status, code) the model expects."""
        key = f"h4-{self.seed}-{len(self.events)}-{self.rng.getrandbits(32)}"
        s, js = self.svc.post(path, tok, body, key=key)
        if record or self.rng.random() < 0.05:
            self.recorded.append((key, path, tok, body, (s, js)))
        status, code = want if isinstance(want, tuple) else (want, None)
        ok = s == status and (code is None or err((s, js), status, code))
        self.stats[(kind or path.split("/")[1], s)] = self.stats.get((kind or path.split("/")[1], s), 0) + 1
        if not ok:
            self.violations.append(f"seed {self.seed}: {path} {body} -> {s} {str(js)[:160]}, model {want}")
        if s in (200, 201):
            self.seq += 1
            self.events.append((body["day"], self.seq, kind or "other", data))
            self.highest = max(self.highest, body["day"])
            self.cache.clear()
        return s, js

    # -- the model --
    def cutoff(self, known):
        for day, seq, _, _ in self.events:
            if day > known:
                return seq
        return None

    def timeline(self, cutoff=None):
        """{day: (opened {(d, aid): opened_day}, running {d: (packages, scan day)})} at the end of
        every day 0..highest, from the events with seq < cutoff, in moment order."""
        if ("tl", cutoff) in self.cache:
            return self.cache[("tl", cutoff)]
        evs = sorted((e for e in self.events if cutoff is None or e[1] < cutoff), key=lambda e: (e[0], e[1]))
        running = {d: None for d in self.deps}
        last_scan = {d: None for d in self.deps}
        cover = {}               # aid -> ranges or None (withdrawn); absent before publication
        opened, ends, i = {}, {}, 0

        def holds(d, aid):
            ranges = cover.get(aid)
            a = self.adv[aid]
            v = (running[d] or {}).get((a["eco"], a["pkg"]))
            return ranges is not None and v is not None and any(within(a["eco"], v, r) for r in ranges)

        def settle(pairs, day):
            for pair in pairs:
                if holds(*pair):
                    opened.setdefault(pair, day)
                else:
                    opened.pop(pair, None)

        for day in range(self.highest + 1):
            while i < len(evs) and evs[i][0] == day:
                _, _, kind, data = evs[i]
                i += 1
                if kind == "scan":
                    d, pk = data
                    running[d], last_scan[d] = pk, day
                    settle([(d, aid) for aid in cover], day)
                elif kind == "pub":
                    aid, ranges, _ = data
                    cover[aid] = ranges
                    settle([(d, aid) for d in self.deps], day)
                elif kind == "amend":
                    aid, ranges, _ = data
                    if ranges is not None:
                        cover[aid] = ranges
                    settle([(d, aid) for d in self.deps], day)
                elif kind == "withdraw":
                    cover[data] = None
                    settle([(d, data) for d in self.deps], day)
            ends[day] = (dict(opened), {d: (running[d] or {}, last_scan[d]) for d in self.deps})
        self.cache[("tl", cutoff)] = ends
        return ends

    def sev_at(self, aid, day, cutoff=None):
        sev = None
        for e in sorted(self.events, key=lambda e: (e[0], e[1])):
            if e[2] in ("pub", "amend") and e[3][0] == aid and e[0] <= day and (cutoff is None or e[1] < cutoff) \
                    and e[3][2] is not None:
                sev = e[3][2]
        return sev

    def flagged_at(self, aid, day, cutoff=None):
        return any(e[2] == "flag" and e[3][0] == aid and e[3][1] <= day and (cutoff is None or e[1] < cutoff)
                   for e in self.events)

    def until_at(self, d, aid, day, cutoff=None):
        return max((e[3][3] for e in self.events if e[2] == "accept" and e[3][:2] == (d, aid)
                    and e[3][2] <= day <= e[3][3] and (cutoff is None or e[1] < cutoff)), default=None)

    def setting_at(self, d, day):
        crit, windows = self.crit0[d], self.windows0[d]
        for e in self.events:
            if e[2] == "change" and e[3][0] == d and e[0] <= day:
                crit = e[3][1] if e[3][1] is not None else crit
                windows = e[3][2] if e[3][2] is not None else windows
        return crit, windows

    def read(self, as_of=None, known=None):
        """(exposure rows, summary) the service should answer."""
        day = self.highest if as_of is None else as_of
        cutoff = None if known is None else self.cutoff(known)
        opened, running = self.timeline(cutoff)[day]
        rows, risk = [], 0
        for (d, aid), op in sorted(opened.items()):
            a = self.adv[aid]
            pk = running[d][0]
            sev = self.sev_at(aid, day, cutoff)
            due = fix_by(op, sev)
            x = self.flagged_at(aid, day, cutoff)
            until = self.until_at(d, aid, day, cutoff)
            rows.append({"deployment_id": d, "advisory_id": aid, "ecosystem": a["eco"], "package": a["pkg"],
                         "version": pk[(a["eco"], a["pkg"])], "via": tops(pk, self.rules.needs)[(a["eco"], a["pkg"])],
                         "opened_day": op, "fix_by": due, "exploited": x, "overdue": day > due and until is None,
                         "accepted_until": until})
            if until is None:
                risk += self.setting_at(d, day)[0] * sev * (10 if x else 1) * (5 if day > due else 1)
        summ = {"day": day, "open_exposures": len(rows), "overdue": sum(r["overdue"] for r in rows),
                "exploited_open": sum(r["exploited"] for r in rows), "risk": risk}
        return rows, summ

    def dep_at(self, d, as_of=None):
        day = self.highest if as_of is None else as_of
        crit, windows = self.setting_at(d, day)
        pk, last = self.timeline()[day][1][d]
        if as_of is None:
            last = max((e[0] for e in self.events if e[2] == "scan" and e[3][0] == d), default=None)
        return {"deployment_id": d, "team_id": self.deps[d]["team_id"], "criticality": crit, "windows": windows,
                "packages": [{"ecosystem": e, "package": p, "version": v} for (e, p), v in sorted(pk.items())],
                "last_scan_day": last}

    def open_now(self):
        return self.timeline()[self.highest][0]

    def running_now(self):
        return {d: dict(v[0]) for d, v in self.timeline()[self.highest][1].items()}

    # -- the driver --
    next_version_peek = S3.History.next_version_peek

    def next_version(self, p):
        text, self.cursor[p] = S2._next(p[0], self.cursor[p], self.rng)
        return text

    def rand_ranges(self, p):
        rng = self.rng
        vs = [t for t, _ in self.releases[p]]
        out = []
        for _ in range(rng.choice((1, 1, 1, 2))):
            i = rng.randrange(len(vs))
            lo = None if rng.random() < 0.3 else vs[i]
            j = rng.randrange(i + 1, len(vs) + 1)
            hi = vs[j] if j < len(vs) and rng.random() < 0.8 else None
            out.append({"introduced": lo, "fixed": hi})
        return out

    def scan_body(self, day, pk):
        return {"day": day, "packages": [{"ecosystem": e, "package": n, "version": v} for (e, n), v in sorted(pk.items())]}

    def do_scan(self, d, day, pk):
        stale = day < self.highest - LATE
        tag = "stale" if stale else "late" if day < self.highest else "now"
        self.stats[("scan-" + tag, "sent")] = self.stats.get(("scan-" + tag, "sent"), 0) + 1
        self.send(f"/deployments/{d}/scans", SCAN, self.scan_body(day, pk), (409, "stale_time") if stale else 200,
                  "scan", (d, dict(pk)))

    def run(self):
        rng, svc = self.rng, self.svc
        svc.reset(self.reset)
        plan_up = []
        n_adv = 0
        for day in range(self.days):
            for p in self.pkgs:
                if day == 0 or rng.random() < 0.25:
                    for _ in range(3 if day == 0 else 1):
                        text = self.next_version(p)
                        if self.releases[p] and not older(p[0], self.releases[p][-1][0], text):
                            continue
                        req = S3.History.requires_for(self, p) if self.releases[p] and rng.random() < 0.3 else []
                        body = {"ecosystem": p[0], "package": p[1], "version": text, "day": day,
                                "requires": [{"package": q[1], "range": r} for q, r in req]}
                        s, _ = self.send("/releases", FEED, body, 201, "release")
                        if s == 201:
                            self.releases[p].append((text, req))
            for _ in range(rng.choice((0, 1, 1, 2))):
                p = rng.choice(self.pkgs)
                n_adv += 1
                aid = f"VA{n_adv:03}"
                ranges, sev = self.rand_ranges(p), rng.choice((10, 39, 40, 69, 70, 89, 90, 100))
                self.adv[aid] = {"eco": p[0], "pkg": p[1], "published": day, "withdrawn": False, "flagged": False}
                s, _ = self.send("/advisories", FEED, {"advisory_id": aid, "ecosystem": p[0], "package": p[1], "ranges": ranges,
                                                       "severity": sev, "likelihood": rng.randint(0, 1000), "day": day},
                                 201, "pub", (aid, ranges, sev))
                if s != 201:
                    del self.adv[aid]
            if self.adv and rng.random() < 0.45:          # amendment
                aid = rng.choice(sorted(self.adv))
                a = self.adv[aid]
                body, ranges, sev = {"day": day}, None, None
                if rng.random() < 0.6:
                    ranges = body["ranges"] = self.rand_ranges((a["eco"], a["pkg"]))
                if rng.random() < 0.5 or ranges is None:
                    sev = body["severity"] = rng.choice((5, 45, 75, 95))
                self.send(f"/advisories/{aid}/amendments", FEED, body, (409, "withdrawn") if a["withdrawn"] else 200,
                          "amend", (aid, ranges, sev))
            if self.adv and rng.random() < 0.12:          # withdrawal
                aid = rng.choice(sorted(self.adv))
                a = self.adv[aid]
                s, _ = self.send(f"/advisories/{aid}/withdrawal", FEED, {"day": day},
                                 (409, "withdrawn") if a["withdrawn"] else 200, "withdraw", aid)
                if s == 200:
                    a["withdrawn"] = True
            if self.adv and rng.random() < 0.35:          # exploit flag, often late
                aid = rng.choice(sorted(self.adv))
                a = self.adv[aid]
                body = {"day": day}
                r = rng.random()
                if r < 0.5:
                    body["since"] = rng.randint(a["published"], day)
                elif r < 0.6 and a["published"] > 0:
                    body["since"] = rng.randint(0, a["published"] - 1)
                want = (409, "withdrawn") if a["withdrawn"] else (409, "already_exploited") if a["flagged"] else \
                    (409, "before_publication") if body.get("since", day) < a["published"] else 200
                s, _ = self.send(f"/advisories/{aid}/exploited", FEED, body, want, "flag", (aid, body.get("since", day)))
                if s == 200:
                    a["flagged"] = True
            if day and rng.random() < 0.15:               # yank
                p = rng.choice(self.pkgs)
                cands = [t for t, _ in self.releases[p][-3:] if not any(same(p[0], t, y) for y in self.yanked.get(p, ()))]
                if cands:
                    v = rng.choice(cands)
                    s, _ = self.send("/yanks", FEED, {"ecosystem": p[0], "package": p[1], "version": v, "day": day}, 200, "yank")
                    if s == 200:
                        self.yanked.setdefault(p, []).append(v)
            if rng.random() < 0.2:                        # freeze
                d = rng.choice(sorted(self.deps))
                start = day + rng.randint(0, 3)
                until = start + rng.randint(0, 3)
                s, _ = self.send("/freezes", OPS, {"deployment_id": d, "from": start, "until": until, "day": day}, 201, "freeze")
                if s == 201:
                    self.frozen.setdefault(d, []).append((start, until))
            if rng.random() < 0.25:                       # criticality / windows
                d = rng.choice(sorted(self.deps))
                body = {"day": day}
                if rng.random() < 0.6:
                    body["criticality"] = rng.randint(1, 5)
                if rng.random() < 0.5 or len(body) == 1:
                    body["windows"] = sorted(rng.sample(range(7), rng.choice((1, 3, 7))))
                s, _ = self.send(f"/deployments/{d}/changes", OPS, body, 200, "change",
                                 (d, body.get("criticality"), body.get("windows")))
                if s == 200:
                    self.deps[d].update({k: v for k, v in body.items() if k != "day"})
            if rng.random() < 0.08:                       # team token rotation
                t = rng.choice(sorted(self.team_tok))
                new = f"h4-{self.seed}-{t}-{day}-{rng.getrandbits(20)}"
                s, _ = self.send("/tokens", OPS, {"team_id": t, "token": new, "day": day}, 200, "token")
                if s == 200:
                    self.team_tok[t] = new
            # what changed: upgrades of the last plan (some fail), random changes
            changed = set()
            for u in plan_up:
                if rng.random() < 0.8:
                    self.truth[u["deployment_id"]][(u["ecosystem"], u["package"])] = S2._spell(u["ecosystem"], u["version"], rng)
                    changed.add(u["deployment_id"])
            for d in self.deps:
                if rng.random() < (0.9 if day == 0 else 0.15):
                    for p in rng.sample(self.pkgs, rng.randint(1, 3)):
                        if rng.random() < 0.1 and p in self.truth[d]:
                            del self.truth[d][p]
                        else:
                            self.truth[d][p] = S2._spell(p[0], rng.choice(self.releases[p])[0], rng)
                    changed.add(d)
            for when, d, sday, pk in [x for x in self.pending if x[0] <= day]:   # late reports due
                self.pending.remove((when, d, sday, pk))
                self.do_scan(d, sday, pk)
            for d in sorted(changed):
                if day and rng.random() < 0.15:
                    self.pending.append((day + rng.randint(1, LATE), d, day, dict(self.truth[d])))
                    continue
                for again in range(2 if rng.random() < 0.1 else 1):
                    if again:
                        p = rng.choice(self.pkgs)
                        self.truth[d][p] = S2._spell(p[0], rng.choice(self.releases[p])[0], rng)
                    self.do_scan(d, day, self.truth[d])
            if day >= 2 and rng.random() < 0.35:          # a late scan of an arbitrary past state
                d = rng.choice(sorted(self.deps))
                back = rng.randint(0, min(LATE + 3, self.highest))
                pk = dict(self.running_now()[d])
                for p in rng.sample(self.pkgs, rng.randint(1, 2)):
                    pk[p] = S2._spell(p[0], rng.choice(self.releases[p])[0], rng)
                self.do_scan(d, self.highest - back, pk)
            # acceptances
            for _ in range(rng.choice((0, 1, 1, 2))):
                live = sorted(self.open_now())
                r = rng.random()
                if live and r < 0.7:
                    d, aid = rng.choice(live)
                    want = 201
                elif r < 0.85:
                    d, aid = rng.choice(sorted(self.deps)), rng.choice(sorted(self.adv) + ["NO-SUCH"])
                    want = 201 if (d, aid) in self.open_now() else (409, "not_exposed")
                else:
                    d, aid = rng.choice(sorted(self.deps)), rng.choice(sorted(self.adv) or ["NO-SUCH"])
                    team = rng.choice(sorted(self.team_tok))
                    own = self.deps[d]["team_id"] == team
                    want = (404, "not_found") if not own else 201 if (d, aid) in self.open_now() else (409, "not_exposed")
                    body = {"deployment_id": d, "advisory_id": aid, "until": day + rng.randint(0, 8), "day": day}
                    self.send("/acceptances", self.team_tok[team], body, want, "accept", (d, aid, day, body["until"]))
                    continue
                tok = OPS if rng.random() < 0.5 else self.team_tok[self.deps[d]["team_id"]]
                body = {"deployment_id": d, "advisory_id": aid, "until": day + rng.randint(0, 8), "day": day}
                self.send("/acceptances", tok, body, want, "accept", (d, aid, day, body["until"]))
            # plan
            slots = rng.choice(self.slot_choices)
            running = self.running_now()
            open_exp = {}
            for (d, aid) in self.open_now():
                if self.until_at(d, aid, day) is None:
                    a = self.adv[aid]
                    ranges = [r for e in self.events if e[2] in ("pub", "amend") and e[3][0] == aid and e[3][1] is not None
                              for r in [e[3][1]]][-1]
                    open_exp.setdefault(d, {}).setdefault((a["eco"], a["pkg"]), []).extend(ranges)
            s, js = self.send("/plans", OPS, {"day": day, "slots": slots}, 201, "plan", record=True)
            self.plans += 1
            plan_up = []
            if s == 201:
                usable = lambda d: day % 7 in self.deps[d]["windows"] and not any(a <= day <= b for a, b in self.frozen.get(d, ()))  # noqa: E731
                bad = rule_violations3(js["plan"], slots, day, usable, running, self.rules, open_exp)
                self.violations += [f"seed {self.seed} day {day}: {b}" for b in bad]
                plan_up = js["plan"]["upgrades"] if not bad else []
        for when, d, sday, pk in self.pending:          # what is still due is reported on the last day
            self.do_scan(d, sday, pk)
        self.pending = []
        return self

    # -- comparing reads --
    def compare(self, label, days=None, knowns=2, deep=True):
        svc, wrong, n = self.svc, [], 0
        rng = random.Random(self.seed * 7 + len(label))
        team_of = {d: x["team_id"] for d, x in self.deps.items()}
        for day in (days if days is not None else range(self.highest + 1)):
            ks = [None] + sorted({day, self.highest} | {rng.randint(day, self.highest) for _ in range(knowns)})
            for known in ks:
                params = {"as_of": day} if known is None else {"as_of": day, "known": known}
                want, wsum = self.read(day, known)
                n += 1
                try:
                    got = exps(svc, limit=rng.choice((1, 7, 500)) if deep else 500, **params)
                except AssertionError as e:
                    wrong.append(f"{params}: {e}")
                    continue
                if got != want:
                    extra = [r for r in got if r not in want][:2]
                    missing = [r for r in want if r not in got][:2]
                    wrong.append(f"{params}: exposures differ ({len(got)} vs {len(want)}); service-only {extra}; model-only {missing}")
                s, js = svc.get("/summary", OPS, **{k: str(v) for k, v in params.items()})
                if (s, js) != (200, wsum):
                    wrong.append(f"{params}: summary {s} {js} vs model {wsum}")
            if deep and day % 3 == 0:
                for d in sorted(self.deps):
                    s, js = svc.get(f"/deployments/{d}", OPS, as_of=str(day))
                    if (s, js) != (200, {"deployment": self.dep_at(d, day)}):
                        wrong.append(f"as_of {day}: deployment {d} {s} {js} vs {self.dep_at(d, day)}")
                t = rng.choice(sorted(self.team_tok))
                known = rng.randint(day, self.highest)
                want = [r for r in self.read(day, known)[0] if team_of[r["deployment_id"]] == t]
                s, js = svc.get("/exposures", self.team_tok[t], as_of=str(day), known=str(known), limit="500")
                if s != 200 or js["exposures"] != want:
                    wrong.append(f"as_of {day} known {known}: team {t} visibility differs ({s})")
        check(f"{label}: {n} as_of/known reads of exposures and summary (and deployments every 3rd day) equal the model",
              not wrong, "; ".join(wrong[:3]))
        want, wsum = self.read()
        got = exps(svc)
        check(f"{label}: current exposures equal the model", got == want,
              f"service-only {[r for r in got if r not in want][:2]}; model-only {[r for r in want if r not in got][:2]}")
        check(f"{label}: current summary equals the model", summary(svc) == wsum, f"{summary(svc)} vs {wsum}")
        badd = [d for d in sorted(self.deps) if svc.get(f"/deployments/{d}", OPS) != (200, {"deployment": self.dep_at(d)})]
        check(f"{label}: current deployment records (packages of the last scan by moment, last_scan_day the highest) equal the model",
              not badd, f"{badd[:2]} {[svc.get(f'/deployments/{d}', OPS) for d in badd[:1]]} vs {[self.dep_at(d) for d in badd[:1]]}")
        return not wrong

    def replays(self, label):
        live = set(self.team_tok.values()) | {FEED, SCAN, OPS}
        retired = 0
        for key, path, tok, body, answer in self.recorded:
            again = self.svc.post(path, tok, body, key=key)
            if tok not in live:          # a team token rotated since: the token check comes first (§4, §5)
                retired += 1
                if not err(again, 401, "unauthenticated"):
                    check(f"{label}: key {key} ({path}) with a since-retired team token -> 401", False, f"{again}")
                    return False
                continue
            if again != answer:
                check(f"{label}: key {key} ({path}) replays its first answer", False,
                      f"first {str(answer)[:150]}; again {str(again)[:150]}")
                return False
        check(f"{label}: all {len(self.recorded)} sampled keys (incl. every plan) replay their first answer "
              f"({retired} sent with a team token retired since: 401)", True)
        return True


# ---- U-AMENDV: amendment validation, order, record, keys (U-04..U-07) ---------------------------

def amend_world(svc):
    world(svc, ["d1", "d2"])
    libz(svc)
    for v in ("1.0.0", "1.1.0", "1.2.0"):
        rel(svc, "wren", "wlib", v, 0)
    adv(svc, "A1", [("1.0.0", "1.3.0")], 50, 1)
    adv(svc, "W1", [(None, "1.1.0")], 60, 1, eco="wren", pkg="wlib")
    rel(svc, None, "other", "1.0.0", 2)          # highest day 2


def u_amendv(svc):
    amend_world(svc)
    good = {"day": 2, "severity": 85}
    for tok, name in ((OPS, "ops"), (SCAN, "scanner"), (T1, "team")):
        expect(f"{name} amends -> 403", amend(svc, "A1", good, tok=tok), 403, "forbidden")
    expect("no token -> 401", amend(svc, "A1", good, tok=None), 401, "unauthenticated")
    expect("unknown token -> 401", amend(svc, "A1", good, tok="nope"), 401, "unauthenticated")
    expect("unknown advisory -> 404", amend(svc, "NOPE", good), 404, "not_found")
    expect("scanner + unknown advisory -> 403 (permission before path)", amend(svc, "NOPE", good, tok=SCAN), 403, "forbidden")
    expect("unknown advisory + bad body + no key -> 404 (path before body)", amend(svc, "NOPE", {"x": 1}, key=None), 404, "not_found")
    bad_bodies = [
        ("empty body", {}), ("day only (neither ranges nor severity)", {"day": 2}),
        ("ranges null", {"day": 2, "ranges": None}), ("severity null", {"day": 2, "severity": None}),
        ("both null", {"day": 2, "ranges": None, "severity": None}),
        ("unknown field", {"day": 2, "severity": 50, "likelihood": 3}), ("extra field", {"day": 2, "severity": 50, "x": 1}),
        ("missing day", {"severity": 50}), ("day as text", {"day": "2", "severity": 50}), ("day negative", {"day": -1, "severity": 50}),
        ("day float", {"day": 2.0, "severity": 50}), ("severity 101", {"day": 2, "severity": 101}),
        ("severity -1", {"day": 2, "severity": -1}), ("severity bool", {"day": 2, "severity": True}),
        ("severity float", {"day": 2, "severity": 50.0}), ("severity text", {"day": 2, "severity": "50"}),
        ("ranges empty", {"day": 2, "ranges": []}), ("ranges object", {"day": 2, "ranges": {"introduced": None, "fixed": "1.2.0"}}),
        ("11 ranges", {"day": 2, "ranges": [{"introduced": None, "fixed": "1.1.0"}] * 11}),
        ("range missing fixed", {"day": 2, "ranges": [{"introduced": "1.0.0"}]}),
        ("range extra key", {"day": 2, "ranges": [{"introduced": None, "fixed": "1.2.0", "x": 1}]}),
        ("introduced == fixed", {"day": 2, "ranges": [{"introduced": "1.2.0", "fixed": "1.2.0"}]}),
        ("introduced > fixed", {"day": 2, "ranges": [{"introduced": "1.3.0", "fixed": "1.2.0"}]}),
        ("not a plain version", {"day": 2, "ranges": [{"introduced": None, "fixed": "1.2"}]}),
        ("wren pre-release in a plain advisory", {"day": 2, "ranges": [{"introduced": None, "fixed": "1.2.0-rc.1"}]}),
        ("version of 65 chars", {"day": 2, "ranges": [{"introduced": None, "fixed": "1." + "1" * 61 + ".0"}]}),
        ("body is a list", [2]),
    ]
    for label, body in bad_bodies:
        expect(f"{label} -> 422", amend(svc, "A1", body), 422, "validation_failed")
    expect("heron-only version in a wren advisory -> 422 (advisory's ecosystem)",
           amend(svc, "W1", {"day": 2, "ranges": [{"introduced": None, "fixed": "1.1.0.post1"}]}), 422, "validation_failed")
    s, js = svc.call("POST", "/advisories/A1/amendments", FEED, raw="{not json", key="malformed-a")
    check("malformed JSON -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    expect("bad body + no key -> 422 (body before key)", amend(svc, "A1", {"day": 2}, key=None), 422, "validation_failed")
    expect("good body, no Idempotency-Key -> 422", amend(svc, "A1", good, key=None), 422, "validation_failed")
    expect("bad body + stale day -> 422 (body before stale_time)", amend(svc, "A1", {"day": 1, "severity": 500}), 422, "validation_failed")
    k = "amend-stale-1"
    r1 = amend(svc, "A1", {"day": 1, "severity": 70}, key=k)
    expect("day below the highest -> 409 stale_time", r1, 409, "stale_time")
    check("stale refusal recorded under its key (replay identical)", amend(svc, "A1", {"day": 1, "severity": 70}, key=k) == r1)
    a1 = adv_record("A1", [("1.0.0", "1.3.0")], 85, 1, amended=2)
    k = "amend-ok-1"
    r = amend(svc, "A1", good, key=k)
    check("severity amendment -> 200 {advisory} with severity, amended_day, ranges and likelihood unchanged, keys in order",
          r == (200, {"advisory": a1}) and list(r[1]["advisory"]) == ADV_KEYS, f"{r}")
    check("GET /advisories/A1 shows the amended record", svc.get("/advisories/A1", OPS) == (200, {"advisory": a1}))
    w_ranges = [{"introduced": "1.0.0+b7", "fixed": "1.2.0-rc.1"}, {"introduced": None, "fixed": "0.9.0"}]
    r2 = amend(svc, "W1", {"day": 3, "ranges": w_ranges})
    want = {**adv_record("W1", [], 60, 1, amended=3, eco="wren", pkg="wlib"), "ranges": w_ranges}
    check("ranges amendment (wren, two ranges, texts with build metadata kept as given) -> 200, severity unchanged",
          r2 == (200, {"advisory": want}), f"{r2}")
    r3 = amend(svc, "A1", {"day": 4, "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 20})
    check("ranges and severity together -> 200, amended_day the later day",
          r3 == (200, {"advisory": adv_record("A1", [(None, "1.2.0")], 20, 1, amended=4)}), f"{r3}")
    check("replay of the first amendment key -> its first answer byte for byte (not the current record)",
          amend(svc, "A1", good, key=k) == r)
    expect("same key, other body -> 409 idempotency_key_reuse", amend(svc, "A1", {"day": 4, "severity": 86}, key=k), 409, "idempotency_key_reuse")
    expect("same key on another path -> 409 idempotency_key_reuse", withdraw(svc, "A1", 4, key=k), 409, "idempotency_key_reuse")
    expect("amendment raised the highest day (release on day 3 -> stale)", rel(svc, None, "late", "1.0.0", 3), 409, "stale_time")
    s, js = amend(svc, "A1", {"day": 4, "severity": 100, "ranges": [{"introduced": None, "fixed": None}]})
    check("both-null range (every version) accepted, severity 100", s == 200 and js["advisory"]["ranges"] == [{"introduced": None, "fixed": None}], f"{s} {js}")


# ---- U-WITHV: withdrawals (U-08, U-09) ---------------------------------------------------------

def u_withv(svc):
    amend_world(svc)
    for tok, name in ((OPS, "ops"), (SCAN, "scanner"), (T2, "team")):
        expect(f"{name} withdraws -> 403", withdraw(svc, "A1", 2, tok=tok), 403, "forbidden")
    expect("unknown advisory -> 404", withdraw(svc, "NOPE", 2), 404, "not_found")
    for label, body in (("extra field", {"day": 2, "x": 1}), ("ranges given", {"day": 2, "ranges": []}),
                        ("empty", {}), ("day text", {"day": "2"}), ("day null", {"day": None}), ("list", [])):
        expect(f"withdrawal {label} -> 422", withdraw(svc, "A1", 2, body=body), 422, "validation_failed")
    expect("no key -> 422", withdraw(svc, "A1", 2, key=None), 422, "validation_failed")
    expect("stale day -> 409 stale_time", withdraw(svc, "A1", 1), 409, "stale_time")
    flag(svc, "A1", 2)
    k = "withdraw-1"
    r = withdraw(svc, "A1", 3, key=k)
    want = adv_record("A1", [("1.0.0", "1.3.0")], 50, 1, exploited=2, withdrawn=3)
    check("withdrawal -> 200 {advisory} with withdrawn_day, last values kept, keys in order",
          r == (200, {"advisory": want}) and list(r[1]["advisory"]) == ADV_KEYS, f"{r}")
    check("GET withdrawn advisory -> 200 with its last values", svc.get("/advisories/A1", OPS) == (200, {"advisory": want}))
    check("replay of the withdrawal key -> identical", withdraw(svc, "A1", 3, key=k) == r)
    expect("withdraw again -> 409 withdrawn", withdraw(svc, "A1", 3), 409, "withdrawn")
    expect("amend withdrawn -> 409 withdrawn", amend(svc, "A1", {"day": 3, "severity": 10}), 409, "withdrawn")
    expect("flag withdrawn (already flagged) -> 409 withdrawn (before already_exploited)", flag(svc, "A1", 3), 409, "withdrawn")
    expect("withdrawn + stale day -> 409 stale_time (stale before state)", amend(svc, "A1", {"day": 2, "severity": 10}), 409, "stale_time")
    expect("withdrawn + bad body -> 422", amend(svc, "A1", {"day": 3}), 422, "validation_failed")
    expect("withdrawn + since before publication -> 409 withdrawn", flag(svc, "A1", 3, since=0, key="wf"), 409, "withdrawn")
    r = withdraw(svc, "W1", 3)
    check("second advisory withdrawn the same day -> 200", r[0] == 200 and r[1]["advisory"]["withdrawn_day"] == 3, f"{r}")
    expect("flag withdrawn, never flagged -> 409 withdrawn", flag(svc, "W1", 4), 409, "withdrawn")
    expect("withdrawn advisories still known: publish again with the same id -> 409 already_exists",
           adv(svc, "A1", [(None, "1.1.0")], 10, 4), 409, "already_exists")


# ---- U-SINCE: late exploit flags (U-14, U-15) ----------------------------------------------------

def u_since(svc):
    world(svc, ["d1", "d2"])
    libz(svc)
    scan(svc, "d1", "1.1.0", 0)
    adv(svc, "S1", [("1.0.0", "1.3.0")], 50, 5)
    adv(svc, "S2", [("1.0.0", "1.3.0")], 50, 5)
    adv(svc, "S3", [("1.0.0", "1.3.0")], 50, 5)
    rel(svc, None, "other", "1.0.0", 10)
    for label, body in (("since null", {"day": 10, "since": None}), ("since text", {"day": 10, "since": "7"}),
                        ("since bool", {"day": 10, "since": True}), ("since negative", {"day": 10, "since": -1}),
                        ("since float", {"day": 10, "since": 7.0}), ("since > day", {"day": 10, "since": 11}),
                        ("unknown field", {"day": 10, "since": 7, "until": 9})):
        expect(f"{label} -> 422", flag(svc, "S1", 10, body=body), 422, "validation_failed")
    expect("unknown advisory + bad since -> 404", flag(svc, "NOPE", 10, body={"day": 10, "since": "x"}), 404, "not_found")
    expect("bad since + stale day -> 422 (body before stale_time)", flag(svc, "S1", 9, body={"day": 9, "since": 10}), 422, "validation_failed")
    expect("since before publication (4 < 5) -> 409 before_publication", flag(svc, "S1", 10, since=4), 409, "before_publication")
    expect("since 0 before publication -> 409 before_publication", flag(svc, "S1", 10, since=0), 409, "before_publication")
    k = "since-1"
    r = flag(svc, "S1", 10, since=7, key=k)
    check("flag day 10 since 7 -> 200, exploited_day 7, keys in order",
          r == (200, {"advisory": adv_record("S1", [("1.0.0", "1.3.0")], 50, 5, exploited=7)}) and list(r[1]["advisory"]) == ADV_KEYS, f"{r}")
    check("replay identical", flag(svc, "S1", 10, since=7, key=k) == r)
    expect("flag again (since before publication) -> 409 already_exploited (before before_publication)",
           flag(svc, "S1", 10, since=1), 409, "already_exploited")
    r = flag(svc, "S2", 10, since=5)
    check("since = published_day -> 200", r[0] == 200 and r[1]["advisory"]["exploited_day"] == 5, f"{r}")
    r = flag(svc, "S3", 10, since=10)
    check("since = day -> 200, exploited_day = day", r[0] == 200 and r[1]["advisory"]["exploited_day"] == 10, f"{r}")
    for day, want in ((6, False), (7, True), (9, True), (10, True)):
        e = one(svc, "d1", "S1", as_of=day)
        check(f"as_of {day}: S1 exploited {want} (from since on, before the flag was accepted)", e is not None and e["exploited"] is want, f"{e}")
    w6, w7 = summary(svc, as_of=6), summary(svc, as_of=7)
    # d1 crit 3; S1, S2, S3 sev 50, fix_by 95: day 6: S2 flagged since 5 -> x10; day 7: S1 too
    check("summary as_of 6: S2 x10 (since 5), S1 and S3 not", w6 == {"day": 6, "open_exposures": 3, "overdue": 0, "exploited_open": 1,
                                                                    "risk": 3 * 50 * 10 + 3 * 50 * 2}, f"{w6}")
    check("summary as_of 7: S1 and S2 x10", w7["risk"] == 3 * 50 * 10 * 2 + 3 * 50 and w7["exploited_open"] == 2, f"{w7}")
    e = one(svc, "d1", "S1", as_of=8, known=9)
    check("as_of 8 known 9: the flag (accepted day 10) is not in the prefix -> exploited false", e is not None and e["exploited"] is False, f"{e}")
    e = one(svc, "d1", "S1", as_of=8, known=10)
    check("as_of 8 known 10: exploited true", e is not None and e["exploited"] is True, f"{e}")
    s9 = summary(svc, as_of=8, known=9)
    check("summary as_of 8 known 9: no flag known", isinstance(s9, dict) and s9["exploited_open"] == 0 and s9["risk"] == 3 * 50 * 3, f"{s9}")


# ---- U-AMENDFX: amendments and withdrawals over time (U-11..U-13) --------------------------------

def u_amendfx(svc):
    world(svc, ["d1", "d2", "d3"])
    libz(svc)
    for v in ("1.0.0", "2.0.0"):
        rel(svc, None, "libq", v, 0)
    scan(svc, "d1", [("plain", "libz", "1.1.0"), ("plain", "libq", "1.0.0")], 0)
    scan(svc, "d2", "1.2.0", 0)
    scan(svc, "d3", "1.4.0", 0)
    adv(svc, "C", [(None, "2.0.0")], 95, 0, pkg="libq")             # d1, fix_by 7
    adv(svc, "A", [("1.0.0", "1.3.0")], 50, 1)                       # d1, d2 opened 1, fix_by 91
    amend(svc, "A", {"day": 3, "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}]})   # d2 closes
    amend(svc, "A", {"day": 5, "ranges": [{"introduced": "1.0.0", "fixed": "1.5.0"}]})   # d2 reopens, d3 opens
    amend(svc, "A", {"day": 7, "severity": 95})                     # fix_by: d1 8, d2/d3 12
    rel(svc, None, "other", "1.0.0", 9)

    def at(day):
        return {(r["deployment_id"], r["advisory_id"]): (r["opened_day"], r["fix_by"], r["overdue"]) for r in exps(svc, as_of=day)}

    want = {
        1: {("d1", "A"): (1, 91, False), ("d2", "A"): (1, 91, False), ("d1", "C"): (0, 7, False)},
        2: {("d1", "A"): (1, 91, False), ("d2", "A"): (1, 91, False), ("d1", "C"): (0, 7, False)},
        3: {("d1", "A"): (1, 91, False), ("d1", "C"): (0, 7, False)},
        4: {("d1", "A"): (1, 91, False), ("d1", "C"): (0, 7, False)},
        5: {("d1", "A"): (1, 91, False), ("d2", "A"): (5, 95, False), ("d3", "A"): (5, 95, False), ("d1", "C"): (0, 7, False)},
        6: {("d1", "A"): (1, 91, False), ("d2", "A"): (5, 95, False), ("d3", "A"): (5, 95, False), ("d1", "C"): (0, 7, False)},
        7: {("d1", "A"): (1, 8, False), ("d2", "A"): (5, 12, False), ("d3", "A"): (5, 12, False), ("d1", "C"): (0, 7, False)},
        8: {("d1", "A"): (1, 8, False), ("d2", "A"): (5, 12, False), ("d3", "A"): (5, 12, False), ("d1", "C"): (0, 7, True)},
        9: {("d1", "A"): (1, 8, True), ("d2", "A"): (5, 12, False), ("d3", "A"): (5, 12, False), ("d1", "C"): (0, 7, True)},
    }
    for day, w in want.items():
        got = at(day)
        check(f"as_of {day}: (opened_day, fix_by, overdue) per exposure as the amendments say", got == w, f"{got} vs {w}")
    now = {(r["deployment_id"], r["advisory_id"]): (r["opened_day"], r["fix_by"], r["overdue"]) for r in exps(svc)}
    check("current read = as_of 9 (severity 95 moves fix_by of the instance opened day 1 to 8: overdue)", now == want[9], f"{now}")
    keys_ok("current", exps(svc))
    s = summary(svc)
    check("summary day 9: risk with severity of day 9, x5 for overdue d1/A and d1/C", s == {
        "day": 9, "open_exposures": 4, "overdue": 2, "exploited_open": 0,
        "risk": 3 * 95 * 5 + 3 * 95 + 3 * 95 + 3 * 95 * 5}, f"{s}")
    s6 = summary(svc, as_of=6)
    check("summary as_of 6: severity 50 of day 6 for A", s6 == {"day": 6, "open_exposures": 4, "overdue": 0, "exploited_open": 0,
                                                                "risk": 3 * 50 * 3 + 3 * 95}, f"{s6}")
    amend(svc, "C", {"day": 10, "severity": 10})
    e = one(svc, "d1", "C")
    check("severity lowered on day 10: C fix_by 0+180, overdue false now", e and (e["fix_by"], e["overdue"]) == (180, False), f"{e}")
    e = one(svc, "d1", "C", as_of=9)
    check("as_of 9 C still fix_by 7, overdue (severity of day 9)", e and (e["fix_by"], e["overdue"]) == (7, True), f"{e}")
    r = withdraw(svc, "A", 11)
    check("withdrawal answered 200", r[0] == 200, f"{r}")
    check("after withdrawal no exposure to A now", all(x["advisory_id"] != "A" for x in exps(svc)))
    check("as_of 10 still shows the three A exposures", sum(x["advisory_id"] == "A" for x in exps(svc, as_of=10)) == 3)
    check("as_of 11 shows none (withdrawn that day)", all(x["advisory_id"] != "A" for x in exps(svc, as_of=11)))
    scan(svc, "d1", [("plain", "libz", "1.2.0"), ("plain", "libq", "1.0.0")], 12)
    check("a new scan inside A's last ranges does not reopen it", all(x["advisory_id"] != "A" for x in exps(svc)))
    s = summary(svc)
    check("summary after withdrawal counts only C", s["open_exposures"] == 1 and s["risk"] == 3 * 10, f"{s}")
    # an amendment the same day as publication, and an exposure continuing through an amendment
    adv(svc, "B", [("1.0.0", "1.3.0")], 30, 12)
    amend(svc, "B", {"day": 12, "ranges": [{"introduced": "1.2.0", "fixed": "1.4.0"}]})
    e = one(svc, "d1", "B")
    check("amended the day it was published, still holding: opened_day 12", e and e["opened_day"] == 12, f"{e}")
    amend(svc, "B", {"day": 13, "ranges": [{"introduced": "1.1.0", "fixed": "1.3.0"}]})
    e = one(svc, "d1", "B")
    check("an amendment that keeps the version inside continues the same exposure (opened_day 12)", e and e["opened_day"] == 12, f"{e}")
    scan(svc, "d3", "1.2.0", 13)
    e = one(svc, "d3", "B")
    check("d3 scanned into B's amended ranges opens on the scan's day", e and e["opened_day"] == 13, f"{e}")


# ---- U-LATE: late scans (U-16..U-20) -------------------------------------------------------------

def u_late(svc):
    deps = [f"e{i}" for i in range(1, 10)]
    world(svc, deps)
    libz(svc)
    adv(svc, "A", [("1.0.0", "1.3.0")], 50, 0)
    for v in ("1.0.0", "1.5.0", "2.0.0"):
        rel(svc, None, "libq", v, 0)
    adv(svc, "B", [("1.0.0", "2.0.0")], 50, 0, pkg="libq")
    scan(svc, "e3", "1.1.0", 7)
    scan(svc, "e4", [("plain", "libq", "1.0.0")], 7)
    scan(svc, "e5", "1.1.0", 8)
    scan(svc, "e5", "1.4.0", 9)
    amend(svc, "B", {"day": 9, "ranges": [{"introduced": "1.5.0", "fixed": "2.0.0"}]})    # e4 (libq 1.0.0) leaves B
    scan(svc, "e1", "1.4.0", 10)
    scan(svc, "e6", "1.4.0", 10)
    scan(svc, "e2", "1.1.0", 12)
    scan(svc, "e4", [("plain", "libq", "1.5.0")], 13)
    scan(svc, "e3", "1.2.0", 15)
    scan(svc, "e7", "1.4.0", 16)
    rel(svc, None, "libz", "1.5.0", 20)                           # highest day 20
    expect("late scan 15 days back (day 5) -> 409 stale_time", scan(svc, "e1", "1.1.0", 5), 409, "stale_time")
    expect("other requests keep the §3 rule (release on day 19 -> stale)", rel(svc, None, "libz", "3.0.0", 19), 409, "stale_time")
    k = "late-e1"
    r = scan(svc, "e1", "1.1.0", 6, key=k)
    want_e1 = {"deployment_id": "e1", "team_id": "t1", "criticality": 3, "windows": list(range(7)),
               "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.4.0"}], "last_scan_day": 10}
    check("late scan 14 days back (day 6) -> 200; answer = the record as it stands (later scan's packages, last_scan_day 10)",
          r == (200, {"deployment": want_e1}), f"{r}")
    check("GET e1 = the same record", svc.get("/deployments/e1", OPS) == (200, {"deployment": want_e1}))
    check("a late scan does not raise the highest day (summary day 20)", summary(svc)["day"] == 20)
    expect("highest day still 20: release on day 19 stale, day 20 fine",
           rel(svc, None, "libz", "3.0.0", 19), 409, "stale_time")
    for day, present in ((5, False), (6, True), (9, True), (10, False)):
        e = one(svc, "e1", "A", as_of=day)
        check(f"e1 as_of {day}: {'exposed (1.1.0, opened 6)' if present else 'not exposed'}",
              (e is not None and e["opened_day"] == 6 and e["version"] == "1.1.0") if present else e is None, f"{e}")
    s, js = svc.get("/deployments/e1", OPS, as_of="7")
    check("e1 as_of 7 runs the late scan's 1.1.0, last_scan_day 6",
          s == 200 and js["deployment"]["packages"][0]["version"] == "1.1.0" and js["deployment"]["last_scan_day"] == 6, f"{js}")
    s, js = svc.get("/deployments/e1", OPS, as_of="5")
    check("e1 as_of 5: nothing scanned yet", s == 200 and js["deployment"]["packages"] == [] and js["deployment"]["last_scan_day"] is None, f"{js}")
    # opened_day moves earlier
    scan(svc, "e2", "1.2.0", 8)
    e = one(svc, "e2", "A")
    check("e2: late scan day 8 inside A moves opened_day 12 -> 8, fix_by follows, version the current 1.1.0",
          e and (e["opened_day"], e["fix_by"], e["version"]) == (8, 98, "1.1.0"), f"{e}")
    e = one(svc, "e2", "A", as_of=9)
    check("e2 as_of 9: version 1.2.0 of the late scan", e and e["version"] == "1.2.0" and e["opened_day"] == 8, f"{e}")
    # split
    scan(svc, "e3", "1.4.0", 11)
    e = one(svc, "e3", "A")
    check("e3 split: open now with opened_day 15", e and e["opened_day"] == 15, f"{e}")
    e10, e11, e14 = (one(svc, "e3", "A", as_of=d) for d in (10, 11, 14))
    check("e3 split: as_of 10 opened 7; as_of 11 and 14 none", e10 and e10["opened_day"] == 7 and e11 is None and e14 is None, f"{e10} {e11} {e14}")
    # merge: B's amendment of day 9 closed e4 (libq 1.0.0); a late scan of day 8 with 1.5.0 keeps it inside
    check("e4 before merge: B opened_day 13", (one(svc, "e4", "B") or {}).get("opened_day") == 13, f"{one(svc, 'e4', 'B')}")
    scan(svc, "e4", [("plain", "libq", "1.5.0")], 8)
    e = one(svc, "e4", "B")
    check("e4 merge: one exposure from day 7", e and e["opened_day"] == 7, f"{e}")
    e = one(svc, "e4", "B", as_of=10)
    check("e4 as_of 10: exposed, version 1.5.0, opened 7", e and e["version"] == "1.5.0" and e["opened_day"] == 7, f"{e}")
    e = one(svc, "e4", "B", as_of=7)
    check("e4 as_of 7: version 1.0.0 (before the late scan's day)", e and e["version"] == "1.0.0", f"{e}")
    # vanish
    check("e5 before: exposed as_of 8", one(svc, "e5", "A", as_of=8) is not None)
    scan(svc, "e5", "1.4.0", 8)
    check("e5 vanish: same-day later scan outside -> not exposed as_of 8", one(svc, "e5", "A", as_of=8) is None)
    # appear
    scan(svc, "e6", "1.1.0", 7)
    e7, e9, e10 = (one(svc, "e6", "A", as_of=d) for d in (7, 9, 10))
    check("e6 appear: exposed as_of 7..9 (opened 7), not from 10", e7 and e9 and e7["opened_day"] == 7 and e10 is None, f"{e7} {e9} {e10}")
    check("e6 not exposed now", one(svc, "e6", "A") is None)
    # same day, accepted later, no later scan: it is what runs now
    r = scan(svc, "e7", "1.1.0", 16)
    check("e7: same-day late scan accepted later -> current packages 1.1.0, last_scan_day 16",
          r[0] == 200 and r[1]["deployment"]["packages"][0]["version"] == "1.1.0" and r[1]["deployment"]["last_scan_day"] == 16, f"{r}")
    e = one(svc, "e7", "A")
    check("e7 open now, opened_day 16", e and e["opened_day"] == 16, f"{e}")
    # unknown_release against every release so far
    r = scan(svc, "e8", "1.5.0", 8)
    check("late scan naming a release accepted on day 20 -> 200", r[0] == 200, f"{r}")
    expect("late scan of a never-released version -> 409 unknown_release", scan(svc, "e8", "9.9.9", 8), 409, "unknown_release")
    # keys recognised before stale_time
    rel(svc, None, "libz", "3.0.0", 30)
    check("after the highest day moves to 30, the day-6 scan's key replays its first answer", scan(svc, "e1", "1.1.0", 6, key=k) == (200, {"deployment": want_e1}))
    expect("a new day-6 scan is now stale", scan(svc, "e1", "1.1.0", 6), 409, "stale_time")
    r = scan(svc, "e9", "1.1.0", 16)
    check("day 16 = 30 - 14 accepted for a never-scanned deployment", r[0] == 200 and r[1]["deployment"]["last_scan_day"] == 16, f"{r}")
    e = one(svc, "e9", "A")
    check("e9 exposed now from 16", e and e["opened_day"] == 16, f"{e}")
    r = scan(svc, "e9", "1.4.0", 20)
    r2 = scan(svc, "e9", "1.2.0", 18)
    check("e9: later late scan (18) under a scan of 20: answer shows 20's packages", r2[0] == 200 and r2[1]["deployment"]["last_scan_day"] == 20
          and r2[1]["deployment"]["packages"][0]["version"] == "1.4.0", f"{r2}")
    e = one(svc, "e9", "A", as_of=19)
    check("e9 as_of 19: still the instance from 16 (1.2.0 from 18 keeps it)", e and e["opened_day"] == 16 and e["version"] == "1.2.0", f"{e}")


# ---- U-KNOWNV / U-KNOWN: reading what was known (U-22, U-23) -------------------------------------

def known_world(svc):
    world(svc, ["k1", "k2", "k3"])
    libz(svc)
    adv(svc, "A", [("1.0.0", "1.3.0")], 50, 0)
    scan(svc, "k1", "1.4.0", 0)
    scan(svc, "k2", "1.1.0", 5)
    rel(svc, None, "x", "1.0.0", 6)              # highest 6
    scan(svc, "k3", "1.1.0", 4)                  # late, accepted while the highest is 6
    rel(svc, None, "x", "1.1.0", 7)              # the first request with a day above 6
    scan(svc, "k1", "1.1.0", 3)                  # late, accepted after it


def u_knownv(svc):
    known_world(svc)
    for path in ("/exposures", "/summary"):
        for label, params in (("known without as_of", {"known": "7"}), ("known below as_of", {"as_of": "5", "known": "4"}),
                              ("known above the highest day", {"as_of": "5", "known": "8"}), ("known empty", {"as_of": "5", "known": ""}),
                              ("known with a sign", {"as_of": "5", "known": "+6"}), ("known with a space", {"as_of": "5", "known": " 6"}),
                              ("known decimal", {"as_of": "5", "known": "6.0"}), ("known text", {"as_of": "5", "known": "six"}),
                              ("known negative", {"as_of": "5", "known": "-6"}), ("bad as_of and bad known", {"as_of": "x", "known": "y"}),
                              ("known non-ASCII digits", {"as_of": "5", "known": "\u0666"})):
            expect(f"{path} {label} -> 422", svc.get(path, OPS, **params), 422, "validation_failed")
        s, js = svc.get(path, OPS, as_of="7", known="7")
        check(f"{path} as_of 7 known 7 (= highest) answers", s == 200, f"{s} {js}")
    expect("unknown deployment_id with a bad known -> 404 first", svc.get("/exposures", OPS, deployment_id="nope", as_of="1", known="0"), 404, "not_found")
    expect("another team's deployment with a bad known -> 404 first", svc.get("/exposures", T2, deployment_id="k1", known="1"), 404, "not_found")
    expect("scanner with a bad known -> 403 first", svc.get("/exposures", SCAN, known="1"), 403, "forbidden")
    expect("team on /summary with known -> 403", svc.get("/summary", T1, as_of="1", known="2"), 403, "forbidden")
    expect("bad limit with a good known -> 422", svc.get("/exposures", OPS, limit="0", as_of="1", known="2"), 422, "validation_failed")
    base = svc.get("/deployments/k1", OPS)
    check("GET /deployments ignores known (alone)", svc.get("/deployments/k1", OPS, known="3") == base, f"{base}")
    check("GET /deployments ignores even a bad known", svc.get("/deployments/k1", OPS, known="x") == base)
    check("GET /deployments as_of 4 with known 5 = as_of 4", svc.get("/deployments/k1", OPS, as_of="4", known="5") == svc.get("/deployments/k1", OPS, as_of="4"))


def u_known(svc):
    known_world(svc)

    def ids(**p):
        return sorted(r["deployment_id"] for r in exps(svc, **p))
    check("as_of 4 known 6: k3's late scan (accepted before the first day-7 request) is in, k1's is not",
          ids(as_of=4, known=6) == ["k3"], f"{ids(as_of=4, known=6)}")
    check("as_of 4 known 7: k1 (opened 3) and k3", ids(as_of=4, known=7) == ["k1", "k3"], f"{ids(as_of=4, known=7)}")
    check("as_of 4 without known = known 7 (the highest)", exps(svc, as_of=4) == exps(svc, as_of=4, known=7))
    check("as_of 3 known 3: nothing (the day-3 late scan came later)", ids(as_of=3, known=3) == [], f"{ids(as_of=3, known=3)}")
    check("as_of 4 known 5: k3's late scan is after the first day-6 request -> nothing", ids(as_of=4, known=5) == [], f"{ids(as_of=4, known=5)}")
    e = [r for r in exps(svc, as_of=4, known=7) if r["deployment_id"] == "k1"][0]
    check("k1 as known on 7: opened_day 3, version 1.1.0, fix_by 93", (e["opened_day"], e["version"], e["fix_by"]) == (3, "1.1.0", 93), f"{e}")
    s6, s7 = summary(svc, as_of=5, known=6), summary(svc, as_of=5, known=7)
    check("summary as_of 5 known 6: k2, k3", s6 == {"day": 5, "open_exposures": 2, "overdue": 0, "exploited_open": 0, "risk": 300}, f"{s6}")
    check("summary as_of 5 known 7: k1, k2, k3", s7["open_exposures"] == 3 and s7["risk"] == 450, f"{s7}")
    # flags, acceptances, amendments, late scans after known
    flag(svc, "A", 8, since=2)
    accept(svc, "k2", "A", 20, 8)
    amend(svc, "A", {"day": 9, "severity": 95})
    scan(svc, "k2", "1.4.0", 9)                 # accepted on day 9 (highest 9)
    rel(svc, None, "x", "1.2.0", 10)
    scan(svc, "k3", "1.4.0", 9)                 # late, accepted on day 10
    r = {x["deployment_id"]: x for x in exps(svc, as_of=5, known=7)}
    check("as_of 5 known 7: the day-8 flag (since 2) not known: exploited false", all(not x["exploited"] for x in r.values()), f"{r}")
    r = {x["deployment_id"]: x for x in exps(svc, as_of=5, known=8)}
    check("as_of 5 known 8: exploited true (since 2)", r and all(x["exploited"] for x in r.values()), f"{r}")
    r = {x["deployment_id"]: x for x in exps(svc, as_of=8, known=8)}
    check("as_of 8 known 8: k2 accepted_until 20, others null", r["k2"]["accepted_until"] == 20 and r["k1"]["accepted_until"] is None, f"{r}")
    r = {x["deployment_id"]: x for x in exps(svc, as_of=7, known=8)}
    check("as_of 7 known 8: acceptance from 8 does not cover 7", r["k2"]["accepted_until"] is None, f"{r}")
    r = {x["deployment_id"]: x for x in exps(svc, as_of=9, known=9)}
    check("as_of 9 known 9: severity 95 of day 9 -> k1 fix_by 3+7=10, k3 still exposed, k2 closed on day 9",
          sorted(r) == ["k1", "k3"] and r["k1"]["fix_by"] == 10, f"{r}")
    r = {x["deployment_id"]: x for x in exps(svc, as_of=9, known=10)}
    check("as_of 9 known 10: k3's late day-9 scan known -> only k1", sorted(r) == ["k1"], f"{r}")
    r = {x["deployment_id"]: x for x in exps(svc, as_of=8, known=9)}
    check("as_of 8 known 9: severity at the end of day 8 (50): k1 fix_by 93", r["k1"]["fix_by"] == 93, f"{r}")
    s = summary(svc, as_of=8, known=8)
    check("summary as_of 8 known 8: k2 accepted (weight 0), k1/k3 x10", s == {"day": 8, "open_exposures": 3, "overdue": 0, "exploited_open": 3,
                                                                              "risk": 2 * 3 * 50 * 10}, f"{s}")
    check("known = highest answers as without known (exposures and summary, every as_of)",
          all(exps(svc, as_of=d) == exps(svc, as_of=d, known=10) and summary(svc, as_of=d) == summary(svc, as_of=d, known=10) for d in range(11)))
    keys_ok("known read", exps(svc, as_of=5, known=6))
    t1 = exps(svc, token=T1, as_of=4, known=7)
    check("team t1 known read sees only its deployments (k1, k3)", sorted(r["deployment_id"] for r in t1) == ["k1", "k3"], f"{t1}")
    s, js = svc.get("/exposures", OPS, as_of="4", known="7", limit="1")
    s2, js2 = svc.get("/exposures", OPS, as_of="4", known="7", limit="1", after="k1/A")
    check("paging a known read: limit 1 -> k1 with has_more; after k1/A -> k3, no more",
          s == 200 and [r["deployment_id"] for r in js["exposures"]] == ["k1"] and js["has_more"] and
          [r["deployment_id"] for r in js2["exposures"]] == ["k3"] and not js2["has_more"], f"{js} {js2}")


# ---- U-ACCV / U-ACCFX / U-RULE4ACC: accepted risk (U-24..U-27, U-21) ----------------------------

def acc_world(svc):
    world(svc, ["a1", "a2", "a3"])          # a1, a3 team t1; a2 team t2
    libz(svc)
    for v in ("1.0.0", "2.0.0"):
        rel(svc, None, "libq", v, 0)
    scan(svc, "a1", [("plain", "libz", "1.1.0"), ("plain", "libq", "1.0.0")], 0)
    scan(svc, "a2", "1.1.0", 0)
    scan(svc, "a3", "1.4.0", 0)
    adv(svc, "A", [("1.0.0", "1.3.0")], 95, 0)       # a1, a2; fix_by 7
    adv(svc, "Q", [(None, "2.0.0")], 30, 0, pkg="libq")
    adv(svc, "W", [(None, "2.0.0")], 30, 0, pkg="libq")
    withdraw(svc, "W", 1)
    flag(svc, "A", 1)
    rel(svc, None, "x", "1.0.0", 2)


def u_accv(svc):
    acc_world(svc)
    good = {"deployment_id": "a1", "advisory_id": "A", "until": 10, "day": 2}
    expect("scanner -> 403", accept(svc, "a1", "A", 10, 2, tok=SCAN), 403, "forbidden")
    expect("feed -> 403", accept(svc, "a1", "A", 10, 2, tok=FEED), 403, "forbidden")
    expect("no token -> 401", accept(svc, "a1", "A", 10, 2, tok=None), 401, "unauthenticated")
    for label, body in (("missing until", {k: v for k, v in good.items() if k != "until"}),
                        ("missing day", {k: v for k, v in good.items() if k != "day"}),
                        ("missing deployment_id", {k: v for k, v in good.items() if k != "deployment_id"}),
                        ("missing advisory_id", {k: v for k, v in good.items() if k != "advisory_id"}),
                        ("extra field", {**good, "from": 2}), ("deployment_id empty", {**good, "deployment_id": ""}),
                        ("deployment_id 65 chars", {**good, "deployment_id": "a" * 65}), ("deployment_id with a space", {**good, "deployment_id": "a 1"}),
                        ("advisory_id integer", {**good, "advisory_id": 5}), ("advisory_id null", {**good, "advisory_id": None}),
                        ("until text", {**good, "until": "10"}), ("until bool", {**good, "until": True}), ("until float", {**good, "until": 10.0}),
                        ("until below day", {**good, "until": 1}), ("day negative", {**good, "day": -1}), ("body a list", [good])):
        expect(f"{label} -> 422", accept(svc, None, None, None, None, body=body), 422, "validation_failed")
    expect("no key -> 422", accept(svc, "a1", "A", 10, 2, key=None), 422, "validation_failed")
    expect("bad body + stale day -> 422 (body before stale)", accept(svc, "a1", "A", 0, 1), 422, "validation_failed")
    expect("stale day -> 409 stale_time", accept(svc, "a1", "A", 10, 1), 409, "stale_time")
    expect("stale day + unknown deployment -> 409 stale_time (stale before deployment)", accept(svc, "nope", "A", 10, 1), 409, "stale_time")
    expect("unknown deployment -> 404", accept(svc, "nope", "A", 10, 2), 404, "not_found")
    expect("unknown deployment + unknown advisory -> 404 (deployment before not_exposed)", accept(svc, "nope", "NOPE", 10, 2), 404, "not_found")
    expect("team t2 on t1's deployment -> 404", accept(svc, "a1", "A", 10, 2, tok=T2), 404, "not_found")
    expect("team t2 on t1's deployment, advisory not exposed -> 404 first", accept(svc, "a3", "A", 10, 2, tok=T2), 404, "not_found")
    expect("unknown advisory -> 409 not_exposed", accept(svc, "a1", "NOPE", 10, 2), 409, "not_exposed")
    expect("advisory the deployment is not exposed to -> 409 not_exposed", accept(svc, "a3", "A", 10, 2), 409, "not_exposed")
    expect("withdrawn advisory -> 409 not_exposed", accept(svc, "a1", "W", 10, 2), 409, "not_exposed")
    kq = "acc-notexp"
    r = accept(svc, "a2", "Q", 10, 2, key=kq)
    expect("advisory on a package the deployment does not run -> 409 not_exposed", r, 409, "not_exposed")
    k = "acc-1"
    r = accept(svc, "a1", "A", 10, 2, tok=T1, key=k)
    check("team t1 on its own deployment -> 201 {acceptance: deployment_id, advisory_id, from, until} in order",
          r == (201, {"acceptance": {"deployment_id": "a1", "advisory_id": "A", "from": 2, "until": 10}})
          and list(r[1]["acceptance"]) == ["deployment_id", "advisory_id", "from", "until"], f"{r}")
    check("replay -> identical", accept(svc, "a1", "A", 10, 2, tok=T1, key=k) == r)
    expect("same key, other body -> 409 idempotency_key_reuse", accept(svc, "a1", "A", 11, 2, tok=T1, key=k), 409, "idempotency_key_reuse")
    r = accept(svc, "a2", "A", 2, 2)
    check("ops on t2's deployment, until = day -> 201", r == (201, {"acceptance": {"deployment_id": "a2", "advisory_id": "A", "from": 2, "until": 2}}), f"{r}")
    r = accept(svc, "a1", "A", 5, 2)
    check("overlapping acceptance -> 201", r[0] == 201, f"{r}")
    r = accept(svc, "a1", "Q", 3, 3)
    check("acceptance on a later day raises the highest day", r[0] == 201 and summary(svc)["day"] == 3, f"{r}")
    scan(svc, "a2", [("plain", "libz", "1.1.0"), ("plain", "libq", "1.0.0")], 3)
    check("the not_exposed refusal is recorded: replay after a2 became exposed -> the same 409",
          err(accept(svc, "a2", "Q", 10, 2, key=kq), 409, "not_exposed"))
    scan(svc, "a3", "1.1.0", 3)
    scan(svc, "a3", "1.4.0", 3)
    expect("exposure opened and closed today -> 409 not_exposed (not open now)", accept(svc, "a3", "A", 9, 3), 409, "not_exposed")


def u_accfx(svc):
    acc_world(svc)
    accept(svc, "a1", "A", 10, 2)
    accept(svc, "a1", "A", 6, 3)
    scan(svc, "a1", [("plain", "libz", "1.4.0"), ("plain", "libq", "1.0.0")], 4)     # closes A on a1
    scan(svc, "a1", [("plain", "libz", "1.1.0"), ("plain", "libq", "1.0.0")], 5)     # reopens, opened 5
    rel(svc, None, "x", "1.1.0", 12)

    def a1(day):
        return one(svc, "a1", "A", as_of=day)
    e1, e2, e3 = a1(1), a1(2), a1(3)
    check("as_of 1: accepted_until null", e1 and e1["accepted_until"] is None, f"{e1}")
    check("as_of 2 and 3: accepted_until 10 (the highest covering until)", e2 and e3 and e2["accepted_until"] == 10 and e3["accepted_until"] == 10, f"{e2} {e3}")
    check("as_of 4: closed", a1(4) is None)
    e5, e8, e10, e11 = a1(5), a1(8), a1(10), a1(11)
    check("as_of 5: the reopened exposure (opened 5) is covered: accepted_until 10", e5 and e5["opened_day"] == 5 and e5["accepted_until"] == 10, f"{e5}")
    e = one(svc, "a2", "A", as_of=8)
    check("as_of 8: a2/A overdue (fix_by 7), not accepted", e and e["overdue"] is True and e["accepted_until"] is None, f"{e}")
    check("as_of 10: accepted (until 10), overdue false (fix_by 5+7=12 anyway)", e10 and e10["accepted_until"] == 10 and not e10["overdue"], f"{e10}")
    check("as_of 11: accepted_until null", e11 and e11["accepted_until"] is None, f"{e11}")
    keys_ok("as_of 5", exps(svc, as_of=5))
    keys_ok("current", exps(svc))
    e = one(svc, "a1", "A")
    check("now (day 12): a1/A overdue (12 > 12? no) and not accepted", e and e["accepted_until"] is None and e["overdue"] is False, f"{e}")
    rel(svc, None, "x", "1.2.0", 13)
    e = one(svc, "a1", "A")
    check("day 13: a1/A overdue", e and e["overdue"] is True, f"{e}")
    # summary: a1/A accepted on 8 -> weight 0, not overdue; still counted open and exploited
    s = summary(svc, as_of=8)
    want_risk = 3 * 95 * 10 * 5 + 3 * 30          # a2/A exploited and overdue; a1/Q
    check("summary as_of 8: accepted exposure counted open and exploited, not overdue, weight 0",
          s == {"day": 8, "open_exposures": 3, "overdue": 1, "exploited_open": 2, "risk": want_risk}, f"{s}")
    # an accepted exposure that is overdue by fix_by
    world(svc, ["b1"])
    libz(svc)
    scan(svc, "b1", "1.1.0", 0)
    adv(svc, "A", [("1.0.0", "1.3.0")], 95, 0)
    accept(svc, "b1", "A", 20, 9)
    e = one(svc, "b1", "A")
    check("past fix_by (7) but accepted on the day read (9): overdue false, accepted_until 20", e and e["overdue"] is False and e["accepted_until"] == 20, f"{e}")
    e = one(svc, "b1", "A", as_of=8)
    check("as_of 8 (before the acceptance): overdue true, accepted_until null", e and e["overdue"] is True and e["accepted_until"] is None, f"{e}")
    s = summary(svc)
    check("summary day 9: overdue 0, risk 0, open 1", s == {"day": 9, "open_exposures": 1, "overdue": 0, "exploited_open": 0, "risk": 0}, f"{s}")


def u_rule4acc(svc):
    world(svc, ["r1", "r2"])
    libz(svc)
    scan(svc, "r1", "1.1.0", 0)
    adv(svc, "A", [("1.0.0", "1.3.0")], 95, 0)
    accept(svc, "r1", "A", 10, 1)
    s, js = plan(svc, 1, 1)
    ups = js["plan"]["upgrades"] if s == 201 else None
    check("plan day 1, 1 slot, the only exposure accepted -> 201, any upgrade allowed or none (D-92)",
          s == 201 and all(u["deployment_id"] == "r1" and u["package"] == "libz" for u in ups), f"{s} {js}")
    scan(svc, "r2", "1.2.0", 2)
    s, js = plan(svc, 2, 2)
    check("plan day 2, 2 slots: r2's unaccepted exposure must be closed (rule 4 counts it; r1's is accepted)",
          s == 201 and any(u["deployment_id"] == "r2" for u in js["plan"]["upgrades"]), f"{s} {js}")
    s, js = plan(svc, 11, 2, key="r4-plan-11")
    check("plan day 11 (acceptance ended): both counted, 2 slots used",
          s == 201 and sorted(u["deployment_id"] for u in js["plan"]["upgrades"]) == ["r1", "r2"], f"{s} {js}")
    first = (s, js)
    scan(svc, "r1", "1.4.0", 11)
    amend(svc, "A", {"day": 11, "severity": 10})
    accept(svc, "r2", "A", 20, 11)
    scan(svc, "r2", "1.4.0", 5)
    check("an answered plan never changes: replay after a scan, a late scan, an amendment and an acceptance -> identical (D-87)",
          plan(svc, 11, 2, key="r4-plan-11") == first)


# ---- U-HIST: random histories against the probe's timeline model ---------------------------------

def u_hist(svc, seeds=(61, 62, 63)):
    for seed in seeds:
        h = History4(svc, seed).run()
        kinds = {k: v for k, v in sorted(h.stats.items())}
        check(f"seed {seed}: every request answered as modelled; rules 3/4 (accepted left out) on {h.plans} plans",
              not h.violations, "; ".join(h.violations[:4]))
        print(f"   seed {seed} statuses {kinds}", flush=True)
        h.compare(f"seed {seed}")
        h.replays(f"seed {seed}")
        expect(f"seed {seed}: known above the highest day -> 422", svc.get("/summary", OPS, as_of="0", known=str(h.highest + 1)), 422, "validation_failed")


class History4I(History4):
    """History4 with reads between the writes (WO-10 caches): after about half of the accepted
    requests, the current exposures and summary and a random past day (sometimes with `known`)
    are read and compared with the model at that point, so every kept day is read before the
    next write that could change it."""

    def __init__(self, svc, seed, **kw):
        super().__init__(svc, seed, **kw)
        self.spot_rng = random.Random(seed * 31)
        self.spots, self.spot_wrong = 0, []

    def send(self, path, tok, body, want, kind=None, data=None, record=False):
        s, js = super().send(path, tok, body, want, kind, data, record)
        if s in (200, 201) and self.spot_rng.random() < 0.5:
            self.spot(f"after {kind or path} day {body.get('day')}")
        return s, js

    def spot(self, label):
        rng = self.spot_rng
        picks = [(None, None), (self.highest, None)]
        day = rng.randint(0, self.highest)
        picks.append((day, None))
        picks.append((day, rng.randint(day, self.highest)))
        if self.highest:
            day = rng.randint(max(0, self.highest - 3), self.highest)
            picks.append((day, rng.randint(day, self.highest)))
        for as_of, known in picks:
            params = {} if as_of is None else {"as_of": as_of} if known is None else {"as_of": as_of, "known": known}
            want, wsum = self.read(as_of, known)
            self.spots += 1
            try:
                got = exps(self.svc, limit=500, **params)
            except AssertionError as e:
                self.spot_wrong.append(f"{label} {params}: {e}")
                continue
            if got != want:
                self.spot_wrong.append(f"{label} {params}: exposures differ ({len(got)} vs {len(want)}); service-only "
                                       f"{[r for r in got if r not in want][:1]}; model-only {[r for r in want if r not in got][:1]}")
            sj = self.svc.get("/summary", OPS, **{k: str(v) for k, v in params.items()})
            if sj != (200, wsum):
                self.spot_wrong.append(f"{label} {params}: summary {sj} vs model {wsum}")


def u_histi(svc, seeds=(81, 82)):
    for seed in seeds:
        h = History4I(svc, seed, days=24).run()
        check(f"seed {seed} interleaved: every request answered as modelled", not h.violations, "; ".join(h.violations[:4]))
        check(f"seed {seed} interleaved: {h.spots} reads between writes (current, as_of, known) equal the model at that point",
              not h.spot_wrong, "; ".join(h.spot_wrong[:3]))
        h.compare(f"seed {seed} interleaved, at the end", knowns=1, deep=False)


# ---- U-DUR4 / U-XFER4: hard kill, export/import (U-32, U-33, U-35) -------------------------------

def wait_healthy(svc, limit=90):
    started = time.monotonic()
    while time.monotonic() - started < limit:
        try:
            if svc.get("/health")[0] == 200:
                return time.monotonic() - started
        except httpx.HTTPError:
            pass
        time.sleep(0.2)
    return None


def u_dur4(svc, container):
    if not container:
        check("skipped (no --container)", False, "U-DUR4 needs --container")
        return
    h = History4(svc, 71, days=22).run()
    check("history built", not h.violations, "; ".join(h.violations[:3]))
    s, doc_before = svc.get("/_test/export")
    subprocess.run(["docker", "kill", container], check=True, capture_output=True)
    subprocess.run(["docker", "start", container], check=True, capture_output=True)
    svc.reconnect()
    took = wait_healthy(svc)
    check(f"healthy after hard kill ({took} s)", took is not None)
    h.compare("after hard kill", knowns=2)
    h.replays("after hard kill")
    s, doc_after = svc.get("/_test/export")
    check("export after hard kill equals the export before", doc_after == doc_before)


def u_xfer4(svc):
    h = History4(svc, 72, days=22).run()
    check("history built", not h.violations, "; ".join(h.violations[:3]))
    s, doc = svc.get("/_test/export")
    check("export 200", s == 200 and isinstance(doc, dict), f"{s}")
    svc.reset()
    expect("after reset as_of 5 -> 422 (history gone)", svc.get("/summary", OPS, as_of="5"), 422, "validation_failed")
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("import 204", s == 204, f"{s} {js}")
    s, doc2 = svc.get("/_test/export")
    check("stage-4 document round-trips exactly", doc2 == doc)
    h.compare("after export/import", knowns=2)
    h.replays("after export/import")
    day = h.highest + 1
    s, doc3 = svc.get("/_test/export")
    first = plan(svc, day, 4)
    svc.call("POST", "/_test/import", body=doc3)
    again = plan(svc, day, 4)
    check("same state, same plan request -> same plan (export/import)", first == again and first[0] == 201, f"{first} vs {again}")
    snap = (svc.get("/summary", OPS, as_of="3", known="5"), exps(svc))
    text = json.dumps(doc3)
    tried = 0
    for old, new in (('"day": 3', '"day": 2'), ('"since": ', '"since": 1 + '), ('"until": ', '"until": 9'), ('"severity": 95', '"severity": 96')):
        if old in text:
            tried += 1
            bad_text = text.replace(old, new, 1)
            s, js = svc.call("POST", "/_test/import", raw=bad_text)
            check(f"tampered stage-4 export ({old} -> {new}) -> 422", err((s, js), 422, "validation_failed"), f"{s} {js}")
    check(f"{tried} tamperings tried", tried > 0)
    check("refused imports changed nothing", (svc.get("/summary", OPS, as_of="3", known="5"), exps(svc)) == snap)


# ---- U-S3IMPORT / U-S12IMPORT: imports and floors (U-29..U-31) -----------------------------------

S3_STEPS = S3.S2_STEPS + [
    ("s3i-20", "/releases", FEED, {"ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 8,
                                   "requires": [{"package": "libz", "range": {"introduced": "1.1.0", "fixed": None}}]}),
    ("s3i-21", "/deployments/d3/scans", SCAN, {"day": 8, "packages": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"},
                                                                      {"ecosystem": "wren", "package": "api", "version": "2.0.0"}]}),
    ("s3i-22", "/advisories/H1/exploited", FEED, {"day": 9}),
    ("s3i-23", "/plans", OPS, {"day": 9, "slots": 2}),
    ("s3i-24", "/deployments/d2/scans", SCAN, {"day": 9, "packages": [{"ecosystem": "heron", "package": "hz", "version": "2.0"}]}),
]
S3_HIGH = 9


def s3_reads(svc, high):
    out = {}
    for day in range(high + 1):
        out[("summary", day)] = svc.get("/summary", OPS, as_of=str(day))
        out[("exposures", day)] = svc.get("/exposures", OPS, as_of=str(day), limit="500")
        for d in ("d1", "d2", "d3"):
            out[(d, day)] = svc.get(f"/deployments/{d}", OPS, as_of=str(day))
    out[("summary", None)] = svc.get("/summary", OPS)
    out[("exposures", None)] = svc.get("/exposures", OPS, limit="500")
    for d in ("d1", "d2", "d3"):
        out[(d, None)] = svc.get(f"/deployments/{d}", OPS)
    for a in ("W1", "H1"):
        out[(a, None)] = svc.get(f"/advisories/{a}", OPS)
    return out


def u_s3import(svc, s3_url):
    if not s3_url:
        check("skipped (no --s3-url)", False, "U-S3IMPORT needs the frozen stage-3 service")
        return
    three = S1.Svc(s3_url)
    three.raw4 = True
    three.reset()
    raw = {key: raw_post(three, path, tok, body, key) for key, path, tok, body in S3_STEPS}
    accepted = [body["day"] for key, path, tok, body in S3_STEPS if raw[key][0] in (200, 201)]
    check(f"stage-3 world built (highest accepted day {max(accepted)})", max(accepted) == S3_HIGH, str({k: v[0] for k, v in raw.items()}))
    before3 = s3_reads(three, S3_HIGH)
    s, doc = three.get("/_test/export")
    check("stage-3 export 200", s == 200 and isinstance(doc, dict), f"{s}")
    svc.reset()
    empty = (svc.get("/summary", OPS), exps(svc))
    text = json.dumps(doc)
    tampered = text.replace('"t1-s2-new"', '"t1-s2-neW"', 1)
    s, js = svc.call("POST", "/_test/import", raw=tampered)
    check("tampered stage-3 document -> 422", tampered != text and err((s, js), 422, "validation_failed"), f"{s} {js}")
    unsigned = {k: v for k, v in doc.items() if k.lower() not in ("mac", "signature", "sig", "hmac")}
    s, js = svc.call("POST", "/_test/import", body=unsigned)
    check("stage-3 document without its signature -> 422", unsigned != doc and err((s, js), 422, "validation_failed"), f"{s} {js} keys={list(doc)}")
    check("refused imports changed nothing", (svc.get("/summary", OPS), exps(svc)) == empty)
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("stage-3 export imported -> 204", s == 204, f"{s} {js}")
    for key, path, tok, body in S3_STEPS:
        got = raw_post(svc, path, tok, body, key)
        check(f"replay of stage-3 key {key} ({path}) byte-identical", got == raw[key], f"{got[0]} {got[1][:160]!r} vs {raw[key][0]} {raw[key][1][:160]!r}")
    after = s3_reads(svc, S3_HIGH)
    wrong = []
    for k, (s3s, s3js) in before3.items():
        s4s, s4js = after[k]
        if k[0] in ("W1", "H1"):
            want = (s3s, {"advisory": {**s3js["advisory"], "amended_day": None, "withdrawn_day": None}})
        elif k[0] == "exposures":
            want = (s3s, {**s3js, "exposures": [{**r, "accepted_until": None} for r in s3js["exposures"]]})
        else:
            want = (s3s, s3js)
        if (s4s, s4js) != want:
            wrong.append(f"{k}: {s4s} {str(s4js)[:160]} vs {str(want)[:160]}")
    check(f"every stage-3 read (as_of 0..{S3_HIGH} and current: exposures, summary, deployments, advisories) answered identically "
          "(stage-4 fields null)", not wrong, "; ".join(wrong[:3]))
    def raw_get(c, path, **params):
        r = c.h.get(path, params=params, headers={"Authorization": f"Bearer {OPS}"})
        return r.status_code, r.content
    raw_wrong = []
    for day in [None] + list(range(S3_HIGH + 1)):
        q = {} if day is None else {"as_of": str(day)}
        for path in ["/summary"] + [f"/deployments/{d}" for d in ("d1", "d2", "d3")]:
            if raw_get(svc, path, **q) != raw_get(three, path, **q):
                raw_wrong.append(f"{path} {q}: {raw_get(svc, path, **q)} vs {raw_get(three, path, **q)}")
    check("D-99: summary and deployment reads after the import byte-identical to stage 3's (as_of 0..9 and current)",
          not raw_wrong, "; ".join(raw_wrong[:2]))
    expect(f"scan dated {S3_HIGH - 1} (within 14 days, below the document's highest day) -> 409 stale_time",
           S2.scan(svc, "d3", [("crane", "cz", "1.0-1")], S3_HIGH - 1), 409, "stale_time")
    expect("known below the document's highest day -> 422", svc.get("/summary", OPS, as_of="3", known=str(S3_HIGH - 1)), 422, "validation_failed")
    expect("known below the floor on /exposures -> 422", svc.get("/exposures", OPS, as_of="0", known="0"), 422, "validation_failed")
    s, js = svc.get("/summary", OPS, as_of="3", known=str(S3_HIGH))
    check("known = the document's highest day answers as the stage-3 as_of read", (s, js) == before3[("summary", 3)], f"{s} {js}")
    s, js = svc.get("/summary", OPS, as_of="0")
    check("as_of 0 answers (the stage-3 document's own as_of floor is 0)", (s, js) == before3[("summary", 0)], f"{s} {js}")
    r = amend(svc, "W1", {"day": 10, "severity": 20})
    check("the quarter continues: amendment of an imported advisory -> 200 in stage-4 format",
          r[0] == 200 and list(r[1]["advisory"]) == ADV_KEYS and r[1]["advisory"]["exploited_day"] == 5, f"{r}")
    r = accept(svc, "d1", "W1", 15, 10)
    check("acceptance of an imported exposure -> 201", r[0] == 201, f"{r}")
    r = S2.scan(svc, "d2", [("heron", "hz", "1.0")], S3_HIGH)
    check(f"scan dated the document's highest day ({S3_HIGH}) accepted (late, but not below the floor)", r[0] == 200, f"{r}")
    s, doc4 = svc.get("/_test/export")
    svc.reset()
    s2, _ = svc.call("POST", "/_test/import", body=doc4)
    check("stage-4 export after a stage-3 import re-imports", s == 200 and s2 == 204)
    expect("the scan floor travels in the stage-4 document", S2.scan(svc, "d3", [("crane", "cz", "1.0-1")], S3_HIGH - 1), 409, "stale_time")
    expect("the known floor travels in the stage-4 document", svc.get("/summary", OPS, as_of="3", known=str(S3_HIGH - 1)), 422, "validation_failed")
    got = raw_post(svc, S3_STEPS[-2][1], S3_STEPS[-2][2], S3_STEPS[-2][3], S3_STEPS[-2][0])
    check("stage-3 plan key still byte-identical after the stage-4 round trip", got == raw[S3_STEPS[-2][0]])
    svc.reset()
    s, js = svc.get("/summary", OPS, as_of="0", known="0")
    check("after reset every floor is 0 (as_of 0 known 0 answers)", s == 200, f"{s} {js}")
    r = S2.scan(svc, "d1", [], 0)
    check("after reset a scan of day 0 is accepted", r[0] == 200, f"{r}")


def u_s12import(svc, s1_url, s2_url):
    if not s2_url or not s1_url:
        check("skipped (needs --s1-url and --s2-url)", False, "U-S12IMPORT needs the frozen stage-1 and stage-2 services")
        return
    two = S1.Svc(s2_url)
    two.raw4 = True
    two.reset()
    for key, path, tok, body in S3.S2_STEPS:
        raw_post(two, path, tok, body, key)
    s, doc = two.get("/_test/export")
    svc.reset()
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("stage-2 export imported -> 204", s == 204, f"{s} {js}")
    high = 7
    expect(f"after a stage-2 import: scan dated {high - 1} (within 14 days) -> 409 stale_time",
           S2.scan(svc, "d1", [], high - 1), 409, "stale_time")
    expect("as_of below the floor -> 422", svc.get("/summary", OPS, as_of=str(high - 1), known=str(high)), 422, "validation_failed")
    s, js = svc.get("/summary", OPS, as_of=str(high), known=str(high))
    check(f"as_of {high} known {high} answers", s == 200 and js["day"] == high, f"{s} {js}")
    r = S2.scan(svc, "d1", [], high)
    check(f"scan dated {high} accepted", r[0] == 200, f"{r}")
    one_ = S1.Svc(s1_url)
    one_.raw4 = True
    recorded = S1.durable_world(one_)
    hi = max(body["day"] for _, _, _, body, (s, _) in recorded if s in (200, 201))
    s, doc = one_.get("/_test/export")
    svc.reset()
    s, js = svc.call("POST", "/_test/import", body=doc)
    check("stage-1 export imported -> 204", s == 204, f"{s} {js}")
    if hi > 0:
        expect(f"after a stage-1 import: scan dated {hi - 1} -> 409 stale_time", S2.scan(svc, "d1", [], hi - 1), 409, "stale_time")
    s, js = svc.get("/summary", OPS, as_of=str(hi), known=str(hi))
    check(f"as_of {hi} known {hi} answers after a stage-1 import", s == 200, f"{s} {js}")


# ---- U-LOAD: full volume, 50 in flight (U-34) -------------------------------------------------------

def u_load(svc):
    sys.path.insert(0, TEST)
    import world_4 as w  # noqa: E402
    q = w.make_quarter(606, profile="interrupted", **w.largest("interrupted"))
    http = w.Http(svc.url)
    world4 = w.World(q, http, 4)
    world4.play()
    check(f"606 largest interrupted played (slowest {http.slowest:.3f} s)", http.slowest < 0.5, f"{http.slowest}")
    rng = random.Random(9)
    sample = rng.sample(sorted(world4.knew), 5)
    for known, as_of in sample:
        want = world4.knew[(known, as_of)]
        got = exps(svc, token=world4.ops, as_of=as_of, known=known)
        got = [{k: r.get(k) for k in want[0]} for r in got] if want else got
        check(f"606 as of {as_of} known {known}: {len(want)} exposures equal the world's", got == want)
    high = world4.accepted
    deps = sorted(world4.deployments)
    advs = sorted(a for a in world4.advisories if a not in world4.gone)
    jobs = []
    for _ in range(400):
        day = rng.randint(0, high)
        kind = rng.random()
        if kind < 0.3:
            jobs.append(("GET", "/exposures", {"as_of": day, "limit": 500}, world4.ops, None))
        elif kind < 0.5:
            jobs.append(("GET", "/exposures", {"as_of": day, "known": rng.randint(day, high), "limit": 500}, world4.ops, None))
        elif kind < 0.6:
            jobs.append(("GET", "/summary", {"as_of": day, "known": rng.randint(day, high)}, world4.ops, None))
        elif kind < 0.75:
            jobs.append(("GET", f"/deployments/{rng.choice(deps)}", {"as_of": day}, world4.ops, None))
        elif kind < 0.9:
            d = rng.choice(deps)
            pk = world4.reported[d] or {}
            body = {"day": high + 1 - 14, "packages": [{**world4.named(p), "version": v} for p, v in sorted(pk.items())]}
            jobs.append(("POST", f"/deployments/{d}/scans", body, world4.scanner, "late"))
        elif kind < 0.97:
            jobs.append(("POST", f"/advisories/{rng.choice(advs)}/amendments", {"day": high + 1, "severity": rng.randint(0, 100)}, world4.feed, "amend"))
        else:
            jobs.append(("GET", "/exposures", {"limit": 500}, world4.ops, None))
    jobs.insert(200, ("POST", "/plans", {"day": high + 1, "slots": 20}, world4.ops, "plan"))  # writes dated so any order is valid

    def fire(job):
        method, path, data, tok, _ = job
        with httpx.Client(base_url=svc.url, timeout=5) as c:
            hd = {"Authorization": f"Bearer {tok}"}
            t = time.monotonic()
            if method == "GET":
                r = c.get(path, params=data, headers=hd)
            else:
                hd["Idempotency-Key"] = f"load-{rng.random()}-{time.monotonic_ns()}"
                r = c.post(path, json=data, headers=hd)
            code = r.status_code if r.status_code < 400 else f"{r.status_code} {r.json().get('error') if r.headers.get('content-type', '').startswith('application/json') else ''}"
            return time.monotonic() - t, code, job
    with concurrent.futures.ThreadPoolExecutor(50) as ex:
        res = list(ex.map(fire, jobs))
    slow = max(res, key=lambda x: x[0])
    bad = [(s, j[1]) for _, s, j in res if not (s == 200 or (j[0] == "POST" and (s in (200, 201) or str(s).startswith("409"))))]
    kinds = {}
    for t, s, j in res:
        k = (j[4] or j[1].split("/")[1], s)
        kinds[k] = kinds.get(k, 0) + 1
    print(f"   load statuses {kinds}", flush=True)
    over = sorted(((t, j[0], j[1], j[4], s) for t, s, j in res if t >= 0.5), reverse=True)
    print(f"   {len(over)} of {len(res)} over 0.5 s; slowest: " + "; ".join(f"{t:.3f} {m} {pth} {k or ''} {s}" for t, m, pth, k, s in over[:8]), flush=True)
    by = {}
    for t, s, j in res:
        by.setdefault(j[4] or j[1].split("/")[1], []).append(t)
    print("   by kind (n, median, max): " + "; ".join(f"{k} {len(v)} {sorted(v)[len(v) // 2]:.3f} {max(v):.3f}" for k, v in sorted(by.items())), flush=True)
    control = [("GET", "/health", {}, world4.ops, None)] * 400
    with concurrent.futures.ThreadPoolExecutor(50) as ex:
        ctl = list(ex.map(fire, control))
    print(f"   control: 400 GET /health with 50 in flight from the same client, slowest {max(t for t, _, _ in ctl):.3f} s", flush=True)
    check(f"{len(jobs)} requests (as_of/known reads, late scans 14 days back, amendments, a plan) with 50 in flight: "
          f"slowest {slow[0]:.3f} s ({slow[2][1]}) < 0.5 s", slow[0] < 0.5 and not bad, f"slowest {slow[0]:.3f} {slow[2][:3]}; bad {bad[:3]}")
    check("late scans 14 days back, amendments and the plan answered under load (none stale, plan 201)", kinds.get(("late", 200), 0) > 0 and not any(k[0] in ("late", "amend") and "stale_time" in str(k[1]) for k in kinds) and kinds.get(("plan", 201)) == 1, f"{kinds}")

    # Variant (director, after D-100): as_of/known pairs drawn at random over the whole quarter, each pair
    # used once in the run, so every known read is cold; all kinds mixed, 50 in flight.
    used = {(j[2].get("as_of"), j[2].get("known"), j[1]) for j in jobs if j[0] == "GET"}
    used |= {(a, k, "/exposures") for k, a in sample}

    def fresh(path):
        while True:
            as_of = rng.randint(0, high - 1)
            known = rng.randint(as_of, high - 1)          # below the highest day: the burst's writes are not in P
            if (as_of, known, path) not in used:
                used.add((as_of, known, path))
                return {"as_of": as_of, "known": known}
    rjobs = []
    for _ in range(600):
        kind = rng.random()
        if kind < 0.4:
            rjobs.append(("GET", "/exposures", {**fresh("/exposures"), "limit": 500}, world4.ops, "known-exp"))
        elif kind < 0.65:
            rjobs.append(("GET", "/summary", fresh("/summary"), world4.ops, "known-sum"))
        elif kind < 0.75:
            rjobs.append(("GET", "/exposures", {"as_of": rng.randint(0, high), "limit": 500}, world4.ops, "asof-exp"))
        elif kind < 0.85:
            rjobs.append(("GET", f"/deployments/{rng.choice(deps)}", {"as_of": rng.randint(0, high)}, world4.ops, "dep"))
        elif kind < 0.93:
            d = rng.choice(deps)
            pk = world4.reported[d] or {}
            body = {"day": high + 2 - 14, "packages": [{**world4.named(p), "version": v} for p, v in sorted(pk.items())]}
            rjobs.append(("POST", f"/deployments/{d}/scans", body, world4.scanner, "late"))
        else:
            rjobs.append(("POST", f"/advisories/{rng.choice(advs)}/amendments", {"day": high + 2, "severity": rng.randint(0, 100)}, world4.feed, "amend"))
    # one plan in the middle, on day high + 2: the writes are dated so that they are neither stale nor
    # refused whichever of them the service accepts first (amendments on high + 2, late scans on
    # high + 2 - 14, within 14 days of high + 1 and of high + 2)
    rjobs.insert(300, ("POST", "/plans", {"day": high + 2, "slots": 20}, world4.ops, "plan"))

    def fire_body(job):
        method, path, data, tok, _ = job
        with httpx.Client(base_url=svc.url, timeout=5) as c:
            hd = {"Authorization": f"Bearer {tok}"}
            t = time.monotonic()
            if method == "GET":
                r = c.get(path, params=data, headers=hd)
            else:
                hd["Idempotency-Key"] = f"loadr-{rng.random()}-{time.monotonic_ns()}"
                r = c.post(path, json=data, headers=hd)
            return time.monotonic() - t, r.status_code, job, r.content
    with concurrent.futures.ThreadPoolExecutor(50) as ex:
        rres = list(ex.map(fire_body, rjobs))
    rslow = max(rres, key=lambda x: x[0])
    rbad = [(s, j[1]) for _, s, j, _ in rres if not (s == 200 or (j[0] == "POST" and s in (200, 201, 409)))]
    rkinds = {}
    for _, s, j, body in rres:
        k = (j[4], s if s < 400 else f"{s} {json.loads(body).get('error') if body[:1] == b'{' else ''}")
        rkinds[k] = rkinds.get(k, 0) + 1
    print(f"   random pairs statuses {rkinds}", flush=True)
    check("random pairs: late scans 14 days back, amendments and the plan answered under load (none stale, plan 201)",
          rkinds.get(("late", 200), 0) > 0 and not any(k[0] in ("late", "amend") and "stale_time" in str(k[1]) for k in rkinds) and rkinds.get(("plan", 201)) == 1,
          f"{rkinds}")
    rover = sorted(((t, j[1], j[4], j[2].get("as_of"), j[2].get("known")) for t, s, j, _ in rres if t >= 0.5), reverse=True)
    print(f"   random pairs: {len(rover)} of {len(rres)} over 0.5 s; slowest: "
          + "; ".join(f"{t:.3f} {k} as_of={a} known={kn}" for t, pth, k, a, kn in rover[:8]), flush=True)
    rby = {}
    for t, s, j, _ in rres:
        rby.setdefault(j[4], []).append(t)
    print("   random pairs by kind (n, median, max): " + "; ".join(
        f"{k} {len(v)} {sorted(v)[len(v) // 2]:.3f} {max(v):.3f}" for k, v in sorted(rby.items())), flush=True)
    check(f"random pairs over the whole quarter, each once: {len(rjobs)} requests with 50 in flight, slowest "
          f"{rslow[0]:.3f} s ({rslow[2][4]}) < 0.5 s", rslow[0] < 0.5 and not rbad,
          f"slowest {rslow[0]:.3f} {rslow[2][:3]}; bad {rbad[:3]}")
    # answers given under load = the same reads one at a time afterwards (known < highest day: later writes not in P)
    reread = [x for x in rres if x[2][4] in ("known-exp", "known-sum") and x[1] == 200]
    reread = rng.sample(reread, min(60, len(reread)))
    differ = []
    for _, _, j, body in reread:
        with httpx.Client(base_url=svc.url, timeout=5) as c:
            r = c.get(j[1], params=j[2], headers={"Authorization": f"Bearer {j[3]}"})
        if r.content != body:
            differ.append((j[1], j[2]))
    check(f"{len(reread)} known reads answered under load equal the same reads one at a time afterwards",
          not differ, f"{differ[:3]}")


PROBES = {"U-AMENDV": u_amendv, "U-WITHV": u_withv, "U-SINCE": u_since, "U-AMENDFX": u_amendfx, "U-LATE": u_late,
          "U-KNOWNV": u_knownv, "U-KNOWN": u_known, "U-ACCV": u_accv, "U-ACCFX": u_accfx, "U-RULE4ACC": u_rule4acc,
          "U-HIST": u_hist, "U-HISTI": u_histi, "U-XFER4": u_xfer4}
SPECIAL = ["U-DUR4", "U-S3IMPORT", "U-S12IMPORT", "U-LOAD"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("--container")
    ap.add_argument("--s1-url")
    ap.add_argument("--s2-url")
    ap.add_argument("--s3-url")
    ap.add_argument("--only")
    ap.add_argument("--skip", default="")
    ap.add_argument("--no-regression", action="store_true")
    a = ap.parse_args()
    DELIVERY[0] = a.url
    svc = Svc(a.url)
    reg, strip, plain = S1.Svc(a.url), S3.Strip3Svc(a.url), S3.PlainStrip3Svc(a.url)
    regression = [] if a.no_regression else [n for n in list(S3.PROBES) + S3.SPECIAL if n != "T-ASOFLOAD"] + \
        list(S2.PROBES) + list(S2.S1_SET)
    names = a.only.split(",") if a.only else list(PROBES) + SPECIAL + regression
    names = [n for n in names if n not in a.skip.split(",")]
    for name in names:
        CURRENT[0] = name
        started = time.monotonic()
        try:
            if name == "U-DUR4":
                u_dur4(svc, a.container)
            elif name == "U-S3IMPORT":
                u_s3import(svc, a.s3_url)
            elif name == "U-S12IMPORT":
                u_s12import(svc, a.s1_url, a.s2_url)
            elif name == "U-LOAD":
                u_load(svc)
            elif name in PROBES:
                PROBES[name](svc)
            elif name == "T-DUR3":
                S3.t_dur3(reg, a.container)
            elif name == "T-S2IMPORT":
                S3.t_s2import(reg, a.s2_url)
            elif name == "T-S1IMPORT":
                S3.t_s1import(reg, a.s1_url)
            elif name == "T-ASOFLOAD":
                S3.t_asofload(reg)
            elif name in S3.PROBES:
                S3.PROBES[name](reg)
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
        print(f"   ({name} {time.monotonic() - started:.1f} s)", flush=True)
    failed = [r for r in RESULTS if not r[1]]
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed")
    for name, _, detail in failed:
        print(f"FAILED {name}: {detail}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
