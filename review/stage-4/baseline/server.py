"""Inspector's baseline Exposure service (stage 4): stage-1 §1-§13 with the stage-2 changes
(ecosystems, per-ecosystem versions, slots, yanks, freezes), the stage-3 changes (requirements on
releases, `via`, rules 3 and 4 with requirements, `as_of`), the stage-4 changes (amendments,
withdrawals, late exploit flags, exposures by moment, late scans, `known`, acceptances) and the
stage-4 "A starting policy" as read in brief D-95 (D-72 with accepted exposures left off).

Written by the inspector from the specification text only (plan/stage-4/spec-stage-4.md,
plan/stage-3/spec-stage-3.md, plan/stage-2/spec-stage-2.md, plan/stage-1/spec-stage-1.md and the
briefs' decisions), as the reference for loss measurement. Not implemented, because the simulator
does not use them: the stage-1, stage-2 and stage-3 imports and their floors. The dashboard
(`dashboard.html`) exists only as a reference target for the inspector's browser check. Standard
library only. Every request that reaches the idempotency step is journalled (fsync) before its
response is sent and replayed on start.

Exposures are not kept up to date in place: each deployment's exposure instances are worked out
again from its scans and the revisions of the advisories on the packages it ever ran, moment by
moment, whenever one of those changes (and from scratch over the known prefix for `known` reads).
"""
from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DATA = os.environ.get("DATA_DIR", "/data")
JOURNAL = os.path.join(DATA, "journal.jsonl")
MAC_KEY = b"exposure-baseline-export-v4"
FORMAT = "exposure-baseline/4"

PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))
ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LATE = 14                 # stage 4: how many days a scan may lag


class Fail(Exception):
    def __init__(self, status, code, message=""):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message or code


def bad(msg="invalid request"):
    return Fail(422, "validation_failed", msg)


# ---- versions (spec stage 2, "Versions") ------------------------------------------------------
NUM = r"(?:0|[1-9][0-9]{0,8})"
PLAIN = re.compile(rf"({NUM})\.({NUM})\.({NUM})")
WREN = re.compile(rf"({NUM})\.({NUM})\.({NUM})"
                  r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                  r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")
HERON = re.compile(rf"(?:({NUM})!)?({NUM}(?:\.{NUM}){{0,4}})"
                   rf"(?:(a|b|rc)({NUM})|\.(post|dev)({NUM}))?")
CRANE = re.compile(rf"(?:({NUM}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
CRANE_PAD = 70          # a 64-character part has fewer runs than this


def _plain(text):
    m = PLAIN.fullmatch(text)
    return None if not m else tuple(int(p) for p in m.groups())


def _wren(text):
    m = WREN.fullmatch(text)
    if not m:
        return None
    core = tuple(int(p) for p in m.groups()[:3])
    if m.group(4) is None:
        return core + ((1,),)
    ids = []
    for ident in m.group(4).split("."):
        if ident.isdigit():
            if not re.fullmatch(NUM, ident):
                return None
            ids.append((1, int(ident), ""))       # numeric is newer than alphanumeric
        else:
            ids.append((0, 0, ident))
    return core + ((0, tuple(ids)),)


def _heron(text):
    m = HERON.fullmatch(text)
    if not m:
        return None
    epoch = int(m.group(1) or 0)
    rel = [int(p) for p in m.group(2).split(".")]
    rel += [0] * (5 - len(rel))
    if m.group(3):
        kind, n = m.group(3), int(m.group(4))
    elif m.group(5):
        kind, n = m.group(5), int(m.group(6))
    else:
        kind, n = None, 0
    return (epoch, tuple(rel), HERON_RANK[kind], n)


def _char(c):
    if c == "~":
        return 0
    if c.isalpha():
        return 2 + ord(c)
    return {".": 300, "+": 301}[c]


def _crane_part(text):
    runs = re.findall(r"([^0-9]*)([0-9]*)", text)
    pairs = []
    for nd, dg in runs:
        if not nd and not dg:
            continue
        if len(dg) > 9:
            return None
        pairs.append((tuple(_char(c) for c in nd) + (1,), int(dg or 0)))
    pairs += [((1,), 0)] * (CRANE_PAD - len(pairs))
    return tuple(pairs)


def _crane(text):
    m = CRANE.fullmatch(text)
    if not m:
        return None
    up, rev = _crane_part(m.group(2)), _crane_part(m.group(3) or "0")
    if up is None or rev is None:
        return None
    return (int(m.group(1) or 0), up, rev)


PARSERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


@functools.lru_cache(maxsize=1 << 18)
def _key(eco, text):
    return PARSERS[eco](text) if len(text) <= 64 else None


def ver(eco, text):
    """The order key of `text` in ecosystem `eco`; equal keys are the same version."""
    key = _key(eco, text) if isinstance(text, str) else None
    if key is None:
        raise bad(f"not a {eco} version: {text!r}")
    return key


# ---- validation helpers --------------------------------------------------------------------
def is_int(x):
    return type(x) is int


def need_int(body, name, lo=None, hi=None):
    if name not in body or not is_int(body[name]):
        raise bad(f"{name} must be an integer")
    v = body[name]
    if (lo is not None and v < lo) or (hi is not None and v > hi):
        raise bad(f"{name} out of range")
    return v


def exact(body, required, optional=()):
    if not isinstance(body, dict):
        raise bad("body must be an object")
    keys = set(body)
    if not set(required) <= keys or not keys <= set(required) | set(optional):
        raise bad("unexpected or missing fields")


def eco_of(body):
    if "ecosystem" not in body:
        return "plain"
    e = body["ecosystem"]
    if not isinstance(e, str) or e not in ECOSYSTEMS:
        raise bad("ecosystem")
    return e


def need_package(body):
    if not isinstance(body.get("package"), str) or not PACKAGE.fullmatch(body["package"]):
        raise bad("package")
    return body["package"]


def windows_ok(w):
    return (isinstance(w, list) and w and all(is_int(x) and 0 <= x <= 6 for x in w)
            and len(set(w)) == len(w))


def inside(eco, v, ranges):
    return any((r["introduced"] is None or v >= ver(eco, r["introduced"]))
               and (r["fixed"] is None or v < ver(eco, r["fixed"])) for r in ranges)


def check_range(eco, r):
    """One range of §3 in ecosystem `eco`; returns (lo, hi) order keys (None: open)."""
    exact(r, ("introduced", "fixed"))
    lo = None if r["introduced"] is None else ver(eco, r["introduced"])
    hi = None if r["fixed"] is None else ver(eco, r["fixed"])
    if lo is not None and hi is not None and not lo < hi:
        raise bad("range")
    return lo, hi


def check_ranges(eco, rs):
    """1 to 10 ranges of §7 in ecosystem `eco`; returns their (lo, hi) order keys."""
    if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
        raise bad("ranges")
    return [check_range(eco, r) for r in rs]


def within(v, lo, hi):
    """Whether order key `v` (None: not running) is inside [lo, hi)."""
    return v is not None and (lo is None or v >= lo) and (hi is None or v < hi)


def canon(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class State:
    def __init__(self):
        self.clear()

    def clear(self):
        self.tokens = {}          # token -> caller
        self.token_of = {}        # caller -> token
        self.ever = set()         # every token any caller holds or held
        self.teams = set()
        self.deps = {}            # id -> dict; packages: {(eco, pkg): text} of the last scan
        self.settings = {}        # dep id -> [(day, criticality, windows)] (changes are never late)
        self.scans = {}           # dep id -> [(day, seq, packages)] in moment order
        self.ever_ran = {}        # (eco, pkg) -> dep ids that some scan reported running it
        self.releases = {}        # (eco, pkg) -> {key: text}
        self.needs = {}           # (eco, pkg, key) -> [((eco, required pkg), lo, hi)]
        self.ordered = {}         # (eco, pkg) -> sorted release keys (planner cache)
        self.via_cache = {}       # id(packages) -> (packages, {(eco, pkg): [names]})
        self.yanked = set()       # (eco, pkg, key)
        self.freezes = {}         # dep id -> [(from, until)]
        self.advisories = {}      # id -> record (current values)
        self.revs = {}            # id -> [(day, seq, bounds, severity)]: publication, amendments
        self.gone = {}            # id -> (day, seq) of its withdrawal
        self.flag_seq = {}        # id -> seq of its exploit flag
        self.by_package = {}      # (eco, pkg) -> [advisory ids]
        self.accs = {}            # (dep, adv) -> [(seq, from, until)]
        self.inst_cache = {}      # dep id -> instances over the whole log
        self.read_cache = {}      # (day, cutoff) -> rows, valid for one `version`
        self.plans = set()
        self.idem = {}            # (caller, key) -> (path, canon body, status, bytes)
        self.day = 0              # highest accepted day
        self.seq = 0              # acceptance sequence of state-changing requests
        self.version = 0
        self.raises = []          # [(day, seq)] each request that raised the highest day

    # ---- reset ---------------------------------------------------------------------------
    def reset(self, body):
        exact(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
        if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
            raise bad()
        tokens, teams, deps = [], {}, {}
        for t in body["teams"]:
            exact(t, ("team_id", "token"))
            if not isinstance(t["team_id"], str) or not IDENT.fullmatch(t["team_id"]) \
                    or t["team_id"] in teams:
                raise bad("team_id")
            teams[t["team_id"]] = t["token"]
            tokens.append(t["token"])
        for name in ("feed_token", "scanner_token", "ops_token"):
            tokens.append(body[name])
        if not all(isinstance(t, str) and t for t in tokens) or len(set(tokens)) != len(tokens):
            raise bad("tokens")
        for d in body["deployments"]:
            exact(d, ("deployment_id", "team_id", "criticality", "windows"))
            did = d["deployment_id"]
            if not isinstance(did, str) or not IDENT.fullmatch(did) or did in deps:
                raise bad("deployment_id")
            if not isinstance(d["team_id"], str) or d["team_id"] not in teams:
                raise bad("team_id")
            need_int(d, "criticality", 1, 5)
            if not windows_ok(d["windows"]):
                raise bad("windows")
            deps[did] = {"deployment_id": did, "team_id": d["team_id"],
                         "criticality": d["criticality"], "windows": list(d["windows"]),
                         "packages": {}, "last_scan_day": None}
        self.clear()
        self.teams = set(teams)
        self.deps = deps
        self.settings = {did: [(-1, d["criticality"], d["windows"])] for did, d in deps.items()}
        for tid, tok in teams.items():
            self.give(f"team:{tid}", tok)
        for role in ("feed", "scanner", "ops"):
            self.give(role, body[f"{role}_token"])

    def give(self, caller, token):
        old = self.token_of.get(caller)
        if old is not None:
            self.tokens.pop(old, None)
        self.tokens[token] = caller
        self.token_of[caller] = token
        self.ever.add(token)

    # ---- the timeline (stage 4, "Exposures over time", D-81..D-83) -------------------------
    def fix_by(self, opened, severity):
        return opened + next(days for floor, days in BANDS if severity >= floor)

    def changed(self):
        self.version += 1
        self.read_cache.clear()

    def instances(self, did, cutoff=None):
        """Every exposure instance of a deployment, [advisory, (eco, pkg), opened_day,
        closed_day or None], worked out moment by moment from the requests with a sequence
        below `cutoff` (all of them when None): the deployment runs its last scan up to the
        moment, each advisory has its last revision up to the moment, none before its
        publication or from its withdrawal on. Over the whole log the walk is kept and moved
        on by each later moment (`advance`); a late scan makes it start again."""
        if cutoff is None:
            st = self.inst_cache.get(did)
            if st is None:
                st = self.inst_cache[did] = self.walk(did, None)
            return st["out"]
        return self.walk(did, cutoff)["out"]

    def walk(self, did, cutoff):
        scans = [s for s in self.scans.get(did, ()) if cutoff is None or s[1] < cutoff]
        st = {"out": [], "cover": {}, "held": {}, "running": None, "keys": set(), "last": (-1, 0)}
        if not scans:
            return st
        moments = [(d, q, 0, pk) for d, q, pk in scans]
        keys = st["keys"]
        for s in scans:
            keys.update(s[2])
        for key in keys:
            for aid in self.by_package.get(key, ()):
                for d, q, bounds, _ in self.revs[aid]:
                    if cutoff is None or q < cutoff:
                        moments.append((d, q, 1, (aid, bounds)))
                g = self.gone.get(aid)
                if g is not None and (cutoff is None or g[1] < cutoff):
                    moments.append((g[0], g[1], 1, (aid, None)))
        moments.sort(key=lambda m: (m[0], m[1]))
        for day, seq, kind, data in moments:
            self.step(st, day, seq, kind, data)
        return st

    def step(self, st, day, seq, kind, data):
        """Move a walk on by one moment: a scan (kind 0, packages) or a revision of one
        advisory (kind 1, (advisory, bounds or None))."""
        st["last"] = (day, seq)
        cover, held = st["cover"], st["held"]
        if kind == 0:
            prev, running = st["running"] or {}, data
            st["running"] = running
            for k in running:
                if k not in st["keys"]:       # a package first run now: its advisories as they are
                    st["keys"].add(k)
                    for aid in self.by_package.get(k, ()):
                        cover[aid] = None if aid in self.gone else self.revs[aid][-1][2]
            check = []
            for k in set(prev) | set(running):
                if prev.get(k) != running.get(k):
                    check += [a for a in self.by_package.get(k, ()) if a in cover]
        else:
            aid, bounds = data
            cover[aid] = bounds
            if st["running"] is None:
                return
            check = [aid]
        running, out = st["running"], st["out"]
        for aid in check:
            adv = self.advisories[aid]
            key = (adv["ecosystem"], adv["package"])
            text, bounds = running.get(key), cover.get(aid)
            holds = text is not None and bounds is not None and any(
                within(ver(key[0], text), lo, hi) for lo, hi in bounds)
            inst = held.get(aid)
            if holds and inst is None:
                inst = [aid, key, day, None]
                held[aid] = inst
                out.append(inst)
            elif not holds and inst is not None:
                inst[3] = day
                del held[aid]

    def advance(self, did, day, seq, kind, data):
        """A new moment for a deployment: move its kept walk on, or drop it when the moment is
        not the latest (a late scan)."""
        st = self.inst_cache.get(did)
        if st is None:
            return
        if (day, seq) > st["last"]:
            self.step(st, day, seq, kind, data)
        else:
            del self.inst_cache[did]

    def forget(self, aid, day, bounds):
        """An advisory changed at the latest moment: every deployment that ran its package."""
        adv = self.advisories[aid]
        for did in self.ever_ran.get((adv["ecosystem"], adv["package"]), ()):
            self.advance(did, day, self.seq, 1, (aid, bounds))

    def open_now(self, did, aid):
        return any(i[0] == aid and i[3] is None for i in self.instances(did))

    def running_at(self, did, day, cutoff=None):
        """(packages, day of that scan) of the last scan in moment order with day <= `day`."""
        best = None
        for s in self.scans.get(did, ()):
            if s[0] <= day and (cutoff is None or s[1] < cutoff):
                best = s
        return (best[2], best[0]) if best else ({}, None)

    def settings_at(self, did, day):
        return [s for s in self.settings[did] if s[0] <= day][-1]

    def severity_on(self, aid, day):
        """An advisory's severity at the end of `day`."""
        return [r for r in self.revs[aid] if r[0] <= day][-1][3]

    def exploited_on(self, aid, day, cutoff=None):
        x = self.advisories[aid]["exploited_day"]
        if x is None or (cutoff is not None and self.flag_seq[aid] >= cutoff):
            return False
        return x <= day

    def until_on(self, did, aid, day, cutoff=None):
        """The highest `until` of the acceptances covering `day`, or None."""
        return max((u for q, f, u in self.accs.get((did, aid), ())
                    if f <= day <= u and (cutoff is None or q < cutoff)), default=None)

    def cutoff(self, known):
        """The sequence of the first accepted request with a day above `known`, or None."""
        for day, seq in self.raises:
            if day > known:
                return seq
        return None

    def rows(self, day, cutoff=None):
        """{(dep, adv): (record, weight)} of the exposures holding at the end of `day`, as
        known from the requests below `cutoff`."""
        hit = self.read_cache.get((day, cutoff))
        if hit is not None:
            return hit
        out = {}
        for did in sorted(self.deps):
            insts = [i for i in self.instances(did, cutoff)
                     if i[2] <= day and (i[3] is None or i[3] > day)]
            if not insts:
                continue
            packages, _ = self.running_at(did, day, cutoff)
            crit = self.settings_at(did, day)[1]
            for aid, key, opened, _ in insts:
                sev = self.severity_on(aid, day)
                due = self.fix_by(opened, sev)
                flagged = self.exploited_on(aid, day, cutoff)
                until = self.until_on(did, aid, day, cutoff)
                w = 0
                if until is None:
                    w = crit * sev * (10 if flagged else 1) * (5 if day > due else 1)
                rec = {"deployment_id": did, "advisory_id": aid, "ecosystem": key[0],
                       "package": key[1], "version": packages[key],
                       "via": self.via_map(packages).get(key, []),
                       "opened_day": opened, "fix_by": due, "exploited": flagged,
                       "overdue": day > due and until is None, "accepted_until": until}
                out[(did, aid)] = (rec, w)
        self.read_cache[(day, cutoff)] = out
        return out

    def stale(self, day, late=False):
        if day < self.day - (LATE if late else 0):
            raise Fail(409, "stale_time", "day is before the highest accepted day")

    def as_of(self, query):
        """(day read, cutoff) from `as_of` and `known` (D-88)."""
        if "as_of" not in query:
            if "known" in query:
                raise bad("known needs as_of")
            return self.day, None
        text = query["as_of"]
        if not text.isascii() or not text.isdigit() or int(text) > self.day:
            raise bad("as_of")
        day = int(text)
        if "known" not in query:
            return day, None
        text = query["known"]
        if not text.isascii() or not text.isdigit() or not day <= int(text) <= self.day:
            raise bad("known")
        return day, self.cutoff(int(text))

    # ---- requirements and top-level packages (stage 3) -----------------------------------
    def requires(self, eco, pkg, key):
        return self.needs.get((eco, pkg, key), ())

    def via_map(self, packages):
        """{(eco, pkg): sorted names of the top-level packages reaching it} for a package map."""
        hit = self.via_cache.get(id(packages))
        if hit is not None and hit[0] is packages:
            return hit[1]
        edges = {}
        for (eco, pkg), text in packages.items():
            edges[(eco, pkg)] = [q for q, _, _ in self.requires(eco, pkg, ver(eco, text))
                                 if q in packages]
        required = {q for qs in edges.values() for q in qs}
        via = {k: set() for k in packages}
        for top in packages:
            if top in required:
                continue
            seen, stack = set(), [top]
            while stack:
                k = stack.pop()
                if k in seen:
                    continue
                seen.add(k)
                via[k].add(top[1])
                stack.extend(edges[k])
        result = {k: sorted(v) for k, v in via.items()}
        self.via_cache[id(packages)] = (packages, result)
        return result

    def show_dep(self, d, day=None):
        if day is None:
            crit, windows, packages, last = (d["criticality"], d["windows"], d["packages"],
                                             d["last_scan_day"])
        else:
            _, crit, windows = self.settings_at(d["deployment_id"], day)
            packages, last = self.running_at(d["deployment_id"], day)
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": crit, "windows": list(windows),
                "packages": [{"ecosystem": e, "package": p, "version": v}
                             for (e, p), v in sorted(packages.items())],
                "last_scan_day": last}

    def frozen(self, did, day):
        return any(a <= day <= b for a, b in self.freezes.get(did, ()))

    # ---- the planner: stage 4 "A starting policy" (brief D-95, D-72) ----------------------
    def newer(self, eco, pkg, running):
        """Released, not yanked, strictly newer than `running`; oldest first, as (key, text)."""
        rows = self.releases.get((eco, pkg), {})
        order = self.ordered.get((eco, pkg))
        if order is None or len(order) != len(rows):
            order = self.ordered[(eco, pkg)] = sorted(rows)
        return [(k, rows[k]) for k in order
                if k > running and (eco, pkg, k) not in self.yanked]

    def broken(self, base, moved):
        """Rule 3, third sentence (D-64): the first requirement of or on a moved package that
        does not hold once `moved` ({(eco, pkg): key}) is carried out on `base`, as
        (holder, required), or None."""
        running = {**base, **moved}
        for k, v in running.items():
            for q, lo, hi in self.requires(k[0], k[1], v):
                if (k in moved or q in moved) and not within(running.get(q), lo, hi):
                    return k, q, lo, hi
        return None

    def plan(self, day, slots):
        cands = []
        for did in sorted(self.deps):
            dep = self.deps[did]
            if day % 7 not in dep["windows"] or self.frozen(did, day):
                continue
            for aid, key, opened, closed in self.instances(did):
                if closed is not None or self.until_on(did, aid, day) is not None:
                    continue          # D-95: open now and not accepted on the plan's day
                eco, pkg = key
                text = dep["packages"][key]
                bounds = self.revs[aid][-1][2]
                close = [(k, t) for k, t in self.newer(eco, pkg, ver(eco, text))
                         if not any(within(k, lo, hi) for lo, hi in bounds)]
                if not close:
                    continue
                sev = self.advisories[aid]["severity"]
                due = self.fix_by(opened, sev)
                w = dep["criticality"] * sev * (10 if self.exploited_on(aid, day) else 1) * \
                    (5 if day > due else 1)
                cands.append((-w, did, aid, eco, pkg, close))
        cands.sort(key=lambda c: c[:3])
        bases = {}
        moves = {}                # did -> {(eco, pkg): key}
        upgrades, groups = [], set()
        used = 0
        memo = {}

        def base(did):
            if did not in bases:
                bases[did] = {k: ver(k[0], t) for k, t in self.deps[did]["packages"].items()}
            return bases[did]

        def cost(chosen):
            return sum(1 if k[0] == "plain" or (k[0], k[1], v) not in groups else 0
                       for k, v in chosen.items())

        def add(did, chosen):
            nonlocal used
            used += cost(chosen)
            for k, v in chosen.items():
                if k[0] != "plain":
                    groups.add((k[0], k[1], v))
                moves.setdefault(did, {})[k] = v
                upgrades.append({"deployment_id": did, "ecosystem": k[0], "package": k[1],
                                 "version": self.releases[k][v]})

        def walk():
            added = False
            for _, did, _, eco, pkg, close in cands:
                mine = moves.get(did, {})
                if (eco, pkg) in mine:
                    continue
                for v, _ in close:
                    extra = 0 if eco != "plain" and (eco, pkg, v) in groups else 1
                    if used + extra <= slots and \
                            self.broken(base(did), {**mine, (eco, pkg): v}) is None:
                        add(did, {(eco, pkg): v})
                        added = True
                        break
            return added

        while True:
            while walk():
                pass
            tried = set()         # within one pass the plan does not change
            for _, did, _, eco, pkg, close in cands:
                if (eco, pkg) in moves.get(did, {}):
                    continue
                attempt = (did, eco, pkg, tuple(v for v, _ in close))
                if attempt in tried:
                    continue
                tried.add(attempt)
                mine = moves.get(did, {})
                # the search depends only on these (groups only grow within a plan)
                memo_key = (attempt, frozenset(mine.items()), slots - used, len(groups))
                if memo_key not in memo:
                    memo[memo_key] = self.smallest(base(did), mine, (eco, pkg),
                                                   [v for v, _ in close], slots - used, cost)
                found = memo[memo_key]
                if found:
                    add(did, found)
                    break
            else:
                return upgrades

    def smallest(self, base, mine, key, targets, room, cost):
        """The set of new upgrades of one deployment (packages it runs without an upgrade in
        the plan, strictly newer, released, not yanked) that moves `key` to one of `targets`,
        that rule 3 lets join the plan together (slots: cost <= room) and that has the fewest
        upgrades; ties by the oldest version of `key`, then of the other packages in package
        order. None when there is none. Exact: a broken requirement is mended only by moving
        its required package into its range or its holder to another version, so every
        solution is reached through subsets of itself; the search keeps every branch that can
        still be no larger than the best found."""
        options = {}

        def newer(k):
            if k not in options:
                options[k] = [] if k not in base or k in mine else \
                    [v for v, _ in self.newer(k[0], k[1], base[k])]
            return options[k]

        best = [None, None]       # (sort key, chosen)
        seen = set()

        def rank(chosen):
            others = tuple((k[1], chosen[k]) for k in sorted(chosen) if k != key)
            return (len(chosen), chosen[key], others)

        def search(chosen):
            frozen = frozenset(chosen.items())
            if frozen in seen:
                return
            seen.add(frozen)
            if best[0] is not None and len(chosen) > best[0][0]:
                return
            if cost(chosen) > room:
                return
            problem = self.broken(base, {**mine, **chosen})
            if problem is None:
                r = rank(chosen)
                if best[0] is None or r < best[0]:
                    best[0], best[1] = r, dict(chosen)
                return
            holder, q, lo, hi = problem
            if q not in chosen:
                for v in newer(q):
                    if within(v, lo, hi):
                        search({**chosen, q: v})
            if holder not in chosen:
                for v in newer(holder):
                    search({**chosen, holder: v})

        if key not in base or key in mine:
            return None
        for v in targets:
            search({key: v})
        return best[1]

    # ---- requests ------------------------------------------------------------------------
    def handle(self, caller, method, parts, query, body):
        """Returns (status, payload). `body` is parsed JSON (or None for GET)."""
        route = (method, parts[0] if parts else "", len(parts))
        if route == ("POST", "releases", 1):
            return self.with_key(caller, ("feed",), body, self.p_release)
        if route == ("POST", "advisories", 1):
            return self.with_key(caller, ("feed",), body, self.p_advisory)
        if route == ("POST", "advisories", 3) and parts[2] == "exploited":
            return self.with_key(caller, ("feed",), body, self.p_exploited, path_id=parts[1],
                                 exists=self.advisories)
        if route == ("POST", "advisories", 3) and parts[2] == "amendments":
            return self.with_key(caller, ("feed",), body, self.p_amend, path_id=parts[1],
                                 exists=self.advisories)
        if route == ("POST", "advisories", 3) and parts[2] == "withdrawal":
            return self.with_key(caller, ("feed",), body, self.p_withdraw, path_id=parts[1],
                                 exists=self.advisories)
        if route == ("GET", "advisories", 2):
            self.allow(caller, ("ops",))
            adv = self.advisories.get(parts[1])
            if adv is None:
                raise Fail(404, "not_found", "unknown advisory")
            return 200, {"advisory": adv}
        if route == ("POST", "deployments", 3) and parts[2] == "scans":
            return self.with_key(caller, ("scanner",), body, self.p_scan, path_id=parts[1],
                                 exists=self.deps, late=True)
        if route == ("POST", "deployments", 3) and parts[2] == "changes":
            return self.with_key(caller, ("ops",), body, self.p_change, path_id=parts[1],
                                 exists=self.deps)
        if route == ("GET", "deployments", 2):
            dep = self.readable_dep(caller, parts[1])
            if "as_of" not in query:
                return 200, {"deployment": self.show_dep(dep)}
            text = query["as_of"]
            if not text.isascii() or not text.isdigit() or int(text) > self.day:
                raise bad("as_of")
            return 200, {"deployment": self.show_dep(dep, int(text))}
        if route == ("GET", "exposures", 1):
            return self.g_exposures(caller, query)
        if route == ("GET", "summary", 1):
            self.allow(caller, ("ops",))
            day, cutoff = self.as_of(query)
            rows = self.rows(day, cutoff).values()
            return 200, {"day": day, "open_exposures": len(rows),
                         "overdue": sum(r["overdue"] for r, _ in rows),
                         "exploited_open": sum(r["exploited"] for r, _ in rows),
                         "risk": sum(w for _, w in rows)}
        if route == ("POST", "tokens", 1):
            return self.with_key(caller, ("ops",), body, self.p_token)
        if route == ("POST", "plans", 1):
            return self.with_key(caller, ("ops",), body, self.p_plan)
        if route == ("POST", "yanks", 1):
            return self.with_key(caller, ("feed",), body, self.p_yank)
        if route == ("POST", "freezes", 1):
            return self.with_key(caller, ("ops", "team"), body, self.p_freeze)
        if route == ("POST", "acceptances", 1):
            return self.with_key(caller, ("ops", "team"), body, self.p_accept)
        raise Fail(404, "not_found", "no such route")

    def allow(self, caller, roles):
        role = "team" if caller.startswith("team:") else caller
        if role not in roles:
            raise Fail(403, "forbidden", "not allowed")

    def readable_dep(self, caller, did):
        if caller.startswith("team:"):
            dep = self.deps.get(did)
            if dep is None or dep["team_id"] != caller[5:]:
                raise Fail(404, "not_found", "unknown deployment")
            return dep
        self.allow(caller, ("ops",))
        dep = self.deps.get(did)
        if dep is None:
            raise Fail(404, "not_found", "unknown deployment")
        return dep

    def with_key(self, caller, roles, body, fn, path_id=None, exists=None, late=False):
        """Permission, path id, body; then the key, stale_time and state (inside fn). Each
        accepted request gets the next acceptance sequence: its moment is (day, sequence)."""
        self.allow(caller, roles)
        if path_id is not None and path_id not in exists:
            raise Fail(404, "not_found", "unknown id")
        key, raw, path = body["__key"], body["__body"], body["__path"]
        if raw is None:
            raise bad("malformed body")
        checked = fn(raw, path_id, validate_only=True)
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            raise bad("Idempotency-Key")
        c = canon(raw)
        prior = self.idem.get((caller, key))
        if prior is not None:
            if prior[0] != path or prior[1] != c:
                raise Fail(409, "idempotency_key_reuse", "key used with another request")
            return "replay", prior
        try:
            self.stale(raw["day"], late)
            self.seq += 1
            try:
                status, payload = fn(raw, path_id, checked=checked, caller=caller)
            except Fail:
                self.seq -= 1
                raise
            self.changed()
            if raw["day"] > self.day:
                self.raises.append((raw["day"], self.seq))
                self.day = raw["day"]
        except Fail as f:
            status, payload = f.status, {"error": {"code": f.code, "message": f.message}}
        data = json.dumps(payload).encode()
        self.idem[(caller, key)] = (path, c, status, data)
        return "record", (path, c, status, data)

    # -- the posts: validate_only returns the checked values, else applies --
    def p_release(self, b, _pid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("package", "version", "day"), ("ecosystem", "requires"))
            eco = eco_of(b)
            own = need_package(b)
            need_int(b, "day", 0)
            needs, named = [], set()
            reqs = b.get("requires", [])
            if not isinstance(reqs, list) or len(reqs) > 10:
                raise bad("requires")
            for r in reqs:
                exact(r, ("package", "range"))
                q = need_package(r)
                if q == own or q in named:
                    raise bad("requires names its own package or one twice")
                named.add(q)
                lo, hi = check_range(eco, r["range"])
                needs.append(((eco, q), lo, hi))
            return ver(eco, b["version"]), needs
        eco, pkg, text = eco_of(b), b["package"], b["version"]
        key, needs = checked
        rows = self.releases.setdefault((eco, pkg), {})
        if key in rows:
            raise Fail(409, "already_released", "already released")
        rows[key] = text
        self.needs[(eco, pkg, key)] = needs
        requires = [{"package": r["package"],
                     "range": {"introduced": r["range"]["introduced"],
                               "fixed": r["range"]["fixed"]}}
                    for r in b.get("requires", [])]
        return 201, {"release": {"ecosystem": eco, "package": pkg, "version": text,
                                 "day": b["day"], "requires": requires}}

    def p_advisory(self, b, _pid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                  ("ecosystem",))
            eco = eco_of(b)
            if not isinstance(b["advisory_id"], str) or not IDENT.fullmatch(b["advisory_id"]):
                raise bad("advisory_id")
            need_package(b)
            bounds = check_ranges(eco, b["ranges"])
            need_int(b, "severity", 0, 100)
            need_int(b, "likelihood", 0, 1000)
            need_int(b, "day", 0)
            return bounds
        aid, eco, pkg = b["advisory_id"], eco_of(b), b["package"]
        if aid in self.advisories:
            raise Fail(409, "already_exists", "advisory exists")
        adv = {"advisory_id": aid, "ecosystem": eco, "package": pkg,
               "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                          for r in b["ranges"]],
               "severity": b["severity"], "likelihood": b["likelihood"],
               "published_day": b["day"], "exploited_day": None,
               "amended_day": None, "withdrawn_day": None}
        self.advisories[aid] = adv
        self.revs[aid] = [(b["day"], self.seq, checked, b["severity"])]
        self.by_package.setdefault((eco, pkg), []).append(aid)
        self.forget(aid, b["day"], checked)
        return 201, {"advisory": adv}

    def p_amend(self, b, aid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("day",), ("ranges", "severity"))
            if len(b) < 2:
                raise bad("an amendment needs ranges or severity")
            need_int(b, "day", 0)
            bounds = None
            if "ranges" in b:
                bounds = check_ranges(self.advisories[aid]["ecosystem"], b["ranges"])
            if "severity" in b:
                need_int(b, "severity", 0, 100)
            return bounds
        adv = self.advisories[aid]
        if aid in self.gone:
            raise Fail(409, "withdrawn", "advisory withdrawn")
        if "ranges" in b:
            adv["ranges"] = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                             for r in b["ranges"]]
        if "severity" in b:
            adv["severity"] = b["severity"]
        adv["amended_day"] = b["day"]
        last = self.revs[aid][-1]
        self.revs[aid].append((b["day"], self.seq, checked if checked is not None else last[2],
                               adv["severity"]))
        self.forget(aid, b["day"], self.revs[aid][-1][2])
        return 200, {"advisory": adv}

    def p_withdraw(self, b, aid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("day",))
            need_int(b, "day", 0)
            return None
        adv = self.advisories[aid]
        if aid in self.gone:
            raise Fail(409, "withdrawn", "advisory withdrawn")
        self.gone[aid] = (b["day"], self.seq)
        adv["withdrawn_day"] = b["day"]
        self.forget(aid, b["day"], None)
        return 200, {"advisory": adv}

    def p_exploited(self, b, aid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("day",), ("since",))
            day = need_int(b, "day", 0)
            if "since" in b:
                need_int(b, "since", 0, day)
            return None
        adv = self.advisories[aid]
        if aid in self.gone:
            raise Fail(409, "withdrawn", "advisory withdrawn")
        if adv["exploited_day"] is not None:
            raise Fail(409, "already_exploited", "already flagged")
        since = b.get("since", b["day"])
        if since < adv["published_day"]:
            raise Fail(409, "before_publication", "since is before publication")
        adv["exploited_day"] = since
        self.flag_seq[aid] = self.seq
        return 200, {"advisory": adv}

    def p_scan(self, b, did, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("day", "packages"))
            need_int(b, "day", 0)
            if not isinstance(b["packages"], list):
                raise bad("packages")
            seen, keys = set(), []
            for p in b["packages"]:
                exact(p, ("package", "version"), ("ecosystem",))
                eco = eco_of(p)
                need_package(p)
                keys.append(ver(eco, p["version"]))
                if (eco, p["package"]) in seen:
                    raise bad("package listed twice")
                seen.add((eco, p["package"]))
            return keys
        for p, key in zip(b["packages"], checked):
            if key not in self.releases.get((eco_of(p), p["package"]), {}):
                raise Fail(409, "unknown_release", "not released")
        dep = self.deps[did]
        packages = {(eco_of(p), p["package"]): p["version"] for p in b["packages"]}
        history = self.scans.setdefault(did, [])
        history.append((b["day"], self.seq, packages))
        history.sort(key=lambda s: (s[0], s[1]))
        for k in packages:
            self.ever_ran.setdefault(k, set()).add(did)
        dep["packages"] = history[-1][2]
        dep["last_scan_day"] = history[-1][0]
        self.advance(did, b["day"], self.seq, 0, packages)
        return 200, {"deployment": self.show_dep(dep)}

    def p_change(self, b, did, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("day",), ("criticality", "windows"))
            if len(b) < 2:
                raise bad("change needs criticality or windows")
            need_int(b, "day", 0)
            if "criticality" in b:
                need_int(b, "criticality", 1, 5)
            if "windows" in b and not windows_ok(b["windows"]):
                raise bad("windows")
            return None
        dep = self.deps[did]
        if "criticality" in b:
            dep["criticality"] = b["criticality"]
        if "windows" in b:
            dep["windows"] = list(b["windows"])
        self.settings[did].append((b["day"], dep["criticality"], list(dep["windows"])))
        return 200, {"deployment": self.show_dep(dep)}

    def p_token(self, b, _pid, validate_only=False, checked=None, caller=None):
        if validate_only:
            if not isinstance(b, dict) or ("role" in b) == ("team_id" in b):
                raise bad("exactly one of role or team_id")
            if "role" in b:
                exact(b, ("role", "token", "day"))
                if b["role"] not in ("feed", "scanner"):
                    raise bad("role")
            else:
                exact(b, ("team_id", "token", "day"))
                if not isinstance(b["team_id"], str) or not IDENT.fullmatch(b["team_id"]):
                    raise bad("team_id")
            if not isinstance(b["token"], str) or not b["token"]:
                raise bad("token")
            need_int(b, "day", 0)
            return None
        if "team_id" in b and b["team_id"] not in self.teams:
            raise Fail(404, "not_found", "unknown team")
        if b["token"] in self.ever:
            raise Fail(409, "token_taken", "token taken")
        who = b["role"] if "role" in b else f"team:{b['team_id']}"
        self.give(who, b["token"])
        shown = {"role": b["role"]} if "role" in b else {"team_id": b["team_id"]}
        return 200, {"token": {**shown, "day": b["day"]}}

    def p_plan(self, b, _pid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("day", "slots"))
            need_int(b, "day", 0)
            need_int(b, "slots", 0, 1000)
            return None
        if b["day"] in self.plans:
            raise Fail(409, "already_planned", "plan exists")
        self.plans.add(b["day"])
        return 201, {"plan": {"day": b["day"], "slots": b["slots"],
                              "upgrades": self.plan(b["day"], b["slots"])}}

    def p_yank(self, b, _pid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("package", "version", "day"), ("ecosystem",))
            eco = eco_of(b)
            need_package(b)
            need_int(b, "day", 0)
            return ver(eco, b["version"])
        eco, pkg = eco_of(b), b["package"]
        rows = self.releases.get((eco, pkg), {})
        if checked not in rows:
            raise Fail(409, "unknown_release", "not released")
        if (eco, pkg, checked) in self.yanked:
            raise Fail(409, "already_yanked", "already yanked")
        self.yanked.add((eco, pkg, checked))
        return 200, {"yank": {"ecosystem": eco, "package": pkg, "version": rows[checked],
                              "day": b["day"]}}

    def p_freeze(self, b, _pid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("deployment_id", "from", "until", "day"))
            if not isinstance(b["deployment_id"], str):
                raise bad("deployment_id")
            day = need_int(b, "day", 0)
            start = need_int(b, "from", day)
            need_int(b, "until", start)
            return None
        dep = self.deps.get(b["deployment_id"])
        if dep is None or (caller.startswith("team:") and dep["team_id"] != caller[5:]):
            raise Fail(404, "not_found", "unknown deployment")
        self.freezes.setdefault(dep["deployment_id"], []).append((b["from"], b["until"]))
        return 201, {"freeze": {"deployment_id": dep["deployment_id"], "from": b["from"],
                                "until": b["until"], "day": b["day"]}}

    def p_accept(self, b, _pid, validate_only=False, checked=None, caller=None):
        if validate_only:
            exact(b, ("deployment_id", "advisory_id", "until", "day"))
            for name in ("deployment_id", "advisory_id"):
                if not isinstance(b[name], str) or not IDENT.fullmatch(b[name]):
                    raise bad(name)
            day = need_int(b, "day", 0)
            need_int(b, "until", day)
            return None
        did, aid = b["deployment_id"], b["advisory_id"]
        dep = self.deps.get(did)
        if dep is None or (caller.startswith("team:") and dep["team_id"] != caller[5:]):
            raise Fail(404, "not_found", "unknown deployment")
        if aid not in self.advisories or not self.open_now(did, aid):
            raise Fail(409, "not_exposed", "no open exposure")
        self.accs.setdefault((did, aid), []).append((self.seq, b["day"], b["until"]))
        return 201, {"acceptance": {"deployment_id": did, "advisory_id": aid,
                                    "from": b["day"], "until": b["until"]}}

    def g_exposures(self, caller, query):
        if not (caller == "ops" or caller.startswith("team:")):
            raise Fail(403, "forbidden", "not allowed")
        team = caller[5:] if caller.startswith("team:") else None
        only = query.get("deployment_id")
        if only is not None:
            dep = self.deps.get(only)
            if dep is None or (team is not None and dep["team_id"] != team):
                raise Fail(404, "not_found", "unknown deployment")
        limit = 100
        if "limit" in query:
            text = query["limit"]
            if not re.fullmatch(r"[0-9]{1,4}", text) or not 1 <= int(text) <= 500:
                raise bad("limit")
            limit = int(text)
        after = None
        if "after" in query:
            pieces = query["after"].split("/")
            if len(pieces) != 2 or not all(IDENT.fullmatch(p) for p in pieces):
                raise bad("after")
            after = tuple(pieces)
        eco = query.get("ecosystem")
        if eco is not None and eco not in ECOSYSTEMS:
            raise bad("ecosystem")
        day, cutoff = self.as_of(query)
        table = self.rows(day, cutoff)
        rows = sorted(k for k, (r, _) in table.items()
                      if (only is None or k[0] == only)
                      and (team is None or self.deps[k[0]]["team_id"] == team)
                      and (eco is None or r["ecosystem"] == eco)
                      and (after is None or k > after))
        page = rows[:limit]
        return 200, {"exposures": [table[k][0] for k in page], "has_more": len(rows) > limit}


class Service:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = State()
        self.entries = []
        os.makedirs(DATA, exist_ok=True)
        self.load()

    def load(self):
        if not os.path.exists(JOURNAL):
            self.journal = open(JOURNAL, "a", encoding="utf-8")
            return
        good = []
        with open(JOURNAL, encoding="utf-8") as f:
            for line in f:
                try:
                    entry = json.loads(line)
                except ValueError:
                    break           # a torn last line was never answered
                good.append(entry)
        self.replay(good)
        self.entries = good
        self.rewrite(good)

    def replay(self, entries):
        st = State()
        for e in entries:
            if e["t"] == "reset":
                st.reset(e["body"])
            else:
                st.handle(e["caller"], e["method"], e["parts"], {},
                          {"__key": e["key"], "__body": e["body"], "__path": e["path"]})
        self.state = st

    def rewrite(self, entries):
        tmp = JOURNAL + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            for e in entries:
                f.write(json.dumps(e) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, JOURNAL)
        fd = os.open(DATA, os.O_RDONLY)
        os.fsync(fd)
        os.close(fd)
        self.journal = open(JOURNAL, "a", encoding="utf-8")

    def append(self, entry):
        self.entries.append(entry)
        self.journal.write(json.dumps(entry) + "\n")
        self.journal.flush()
        os.fsync(self.journal.fileno())

    def export(self):
        content = canon(self.entries)
        return {"format": FORMAT, "entries": self.entries,
                "mac": hmac.new(MAC_KEY, content.encode(), hashlib.sha256).hexdigest()}

    def import_(self, doc):
        if not isinstance(doc, dict) or set(doc) != {"format", "entries", "mac"} \
                or doc["format"] != FORMAT or not isinstance(doc["entries"], list) \
                or not isinstance(doc["mac"], str):
            raise bad("not an export of this service")
        mac = hmac.new(MAC_KEY, canon(doc["entries"]).encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, doc["mac"]):
            raise bad("signature")
        old = self.state
        try:
            self.replay(doc["entries"])
        except Exception:
            self.state = old
            raise bad("unreadable export") from None
        self.entries = list(doc["entries"])
        self.journal.close()
        self.rewrite(self.entries)


SERVICE: Service | None = None
PAGE = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html"), "rb").read()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def send(self, status, payload=None, raw=None):
        data = raw if raw is not None else (b"" if payload is None else json.dumps(payload).encode())
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def fail(self, f):
        self.send(f.status, {"error": {"code": f.code, "message": f.message}})

    def read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n) if n else b""
        try:
            return json.loads(raw, parse_constant=lambda c: (_ for _ in ()).throw(ValueError()))
        except (ValueError, UnicodeDecodeError):
            return None

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        url = urlsplit(self.path)
        path = url.path
        body = self.read_body() if method == "POST" else None
        svc = SERVICE
        try:
            if path == "/health" and method == "GET":
                return self.send(200, {"status": "ok"})
            if path == "/dashboard" and method == "GET":
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(PAGE)))
                self.end_headers()
                self.wfile.write(PAGE)
                return None
            if path == "/_test/reset" and method == "POST":
                with svc.lock:
                    if body is None:
                        raise bad("malformed body")
                    st = State()
                    st.reset(body)
                    svc.state = st
                    svc.entries = [{"t": "reset", "body": body}]
                    svc.journal.close()
                    svc.rewrite(svc.entries)
                return self.send(204)
            if path == "/_test/export" and method == "GET":
                with svc.lock:
                    return self.send(200, svc.export())
            if path == "/_test/import" and method == "POST":
                with svc.lock:
                    svc.import_(body)
                return self.send(204)
            auth = self.headers.get("Authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else None
            parts = [p for p in path.split("/")][1:]
            query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
            with svc.lock:
                caller = svc.state.tokens.get(token) if token else None
                if caller is None:
                    raise Fail(401, "unauthenticated", "missing or unknown token")
                wrapped = {"__key": self.headers.get("Idempotency-Key"), "__body": body,
                           "__path": path}
                result = svc.state.handle(caller, method, parts, query, wrapped)
                if result[0] == "record":
                    svc.append({"t": "req", "caller": caller, "method": method,
                                "parts": parts, "path": path, "key": wrapped["__key"],
                                "body": body})
                    return self.send(result[1][2], raw=result[1][3])
                if result[0] == "replay":
                    return self.send(result[1][2], raw=result[1][3])
                return self.send(*result)
        except Fail as f:
            return self.fail(f)


def main():
    global SERVICE
    SERVICE = Service()
    server = ThreadingHTTPServer(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler)
    server.daemon_threads = True
    server.serve_forever()


if __name__ == "__main__":
    main()
