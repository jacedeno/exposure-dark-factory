"""Inspector's baseline Exposure service (stage 1): spec §1-§13 with the §14 starting policy.

Written by the inspector from the specification text only, as the reference for loss
measurement. Standard library only. Every request that reaches the idempotency step is
journalled (fsync) before its response is sent and replayed on start.
"""
from __future__ import annotations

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
MAC_KEY = b"exposure-baseline-export-v1"
FORMAT = "exposure-baseline/1"

VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
IDENT = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))


class Fail(Exception):
    def __init__(self, status, code, message=""):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message or code


def bad(msg="invalid request"):
    return Fail(422, "validation_failed", msg)


def ver(text):
    m = VERSION.fullmatch(text) if isinstance(text, str) else None
    if not m:
        raise bad(f"not a version: {text!r}")
    return tuple(int(p) for p in m.groups())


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


def windows_ok(w):
    return (isinstance(w, list) and w and all(is_int(x) and 0 <= x <= 6 for x in w)
            and len(set(w)) == len(w))


def inside(v, ranges):
    return any((r["introduced"] is None or v >= ver(r["introduced"]))
               and (r["fixed"] is None or v < ver(r["fixed"])) for r in ranges)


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
        self.deps = {}            # id -> dict
        self.releases = {}        # package -> sorted list of (tuple, text)
        self.released = set()     # (package, text)
        self.advisories = {}      # id -> record
        self.by_package = {}      # package -> [advisory ids]
        self.open = {}            # (dep, adv) -> exposure
        self.plans = set()
        self.idem = {}            # (caller, key) -> (path, canon body, status, bytes)
        self.day = 0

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

    # ---- helpers -------------------------------------------------------------------------
    def fix_by(self, opened, severity):
        return opened + next(days for floor, days in BANDS if severity >= floor)

    def weight(self, dep, exp, day):
        adv = self.advisories[exp["advisory_id"]]
        w = dep["criticality"] * adv["severity"]
        if adv["exploited_day"] is not None and adv["exploited_day"] <= day:
            w *= 10
        if day > exp["fix_by"]:
            w *= 5
        return w

    def refresh(self, did, day):
        """Open/close exposures of a deployment after its packages changed."""
        dep = self.deps[did]
        holding = {}
        for pkg, text in dep["packages"].items():
            v = ver(text)
            for aid in self.by_package.get(pkg, ()):
                if inside(v, self.advisories[aid]["ranges"]):
                    holding[aid] = (pkg, text)
        for key in [k for k in self.open if k[0] == did and k[1] not in holding]:
            del self.open[key]
        for aid, (pkg, text) in holding.items():
            e = self.open.get((did, aid))
            if e:
                e["version"] = text
            else:
                self.open[(did, aid)] = {
                    "deployment_id": did, "advisory_id": aid, "package": pkg,
                    "version": text, "opened_day": day,
                    "fix_by": self.fix_by(day, self.advisories[aid]["severity"])}

    def stale(self, day):
        if day < self.day:
            raise Fail(409, "stale_time", "day is before the highest accepted day")

    def show_exposure(self, e):
        adv = self.advisories[e["advisory_id"]]
        return {**e, "exploited": adv["exploited_day"] is not None,
                "overdue": self.day > e["fix_by"]}

    def show_dep(self, d):
        return {"deployment_id": d["deployment_id"], "team_id": d["team_id"],
                "criticality": d["criticality"], "windows": d["windows"],
                "packages": [{"package": p, "version": v}
                             for p, v in sorted(d["packages"].items())],
                "last_scan_day": d["last_scan_day"]}

    # ---- the planner: spec §14 -------------------------------------------------------------
    def plan(self, day, slots):
        cands = []
        for (did, aid), e in self.open.items():
            dep = self.deps[did]
            if day % 7 not in dep["windows"]:
                continue
            target = self.closer(e["package"], ver(e["version"]), self.advisories[aid]["ranges"])
            if target is None:
                continue
            cands.append((-self.weight(dep, e, day), did, aid, e["package"], target))
        cands.sort()
        upgrades, done = [], set()
        for _, did, _, pkg, target in cands:
            if len(upgrades) >= slots:
                break
            if (did, pkg) in done:
                continue
            done.add((did, pkg))
            upgrades.append({"deployment_id": did, "package": pkg, "version": target})
        return upgrades

    def closer(self, pkg, running, ranges):
        for v, text in self.releases.get(pkg, ()):
            if v > running and not inside(v, ranges):
                return text
        return None

    # ---- requests ------------------------------------------------------------------------
    def handle(self, caller, method, parts, query, body):
        """Returns (status, payload). `body` is parsed JSON (or None for GET)."""
        route = (method, parts[0] if parts else "", len(parts))
        if route == ("POST", "releases", 1):
            return self.with_key(caller, "feed", body, self.p_release)
        if route == ("POST", "advisories", 1):
            return self.with_key(caller, "feed", body, self.p_advisory)
        if route == ("POST", "advisories", 3) and parts[2] == "exploited":
            return self.with_key(caller, "feed", body, self.p_exploited, path_id=parts[1],
                                 exists=self.advisories)
        if route == ("GET", "advisories", 2):
            self.allow(caller, "ops")
            adv = self.advisories.get(parts[1])
            if adv is None:
                raise Fail(404, "not_found", "unknown advisory")
            return 200, {"advisory": adv}
        if route == ("POST", "deployments", 3) and parts[2] == "scans":
            return self.with_key(caller, "scanner", body, self.p_scan, path_id=parts[1],
                                 exists=self.deps)
        if route == ("POST", "deployments", 3) and parts[2] == "changes":
            return self.with_key(caller, "ops", body, self.p_change, path_id=parts[1],
                                 exists=self.deps)
        if route == ("GET", "deployments", 2):
            dep = self.readable_dep(caller, parts[1])
            return 200, {"deployment": self.show_dep(dep)}
        if route == ("GET", "exposures", 1):
            return self.g_exposures(caller, query)
        if route == ("GET", "summary", 1):
            self.allow(caller, "ops")
            rows = list(self.open.values())
            return 200, {"day": self.day, "open_exposures": len(rows),
                         "overdue": sum(self.day > e["fix_by"] for e in rows),
                         "exploited_open": sum(self.advisories[e["advisory_id"]]["exploited_day"]
                                               is not None for e in rows),
                         "risk": sum(self.weight(self.deps[e["deployment_id"]], e, self.day)
                                     for e in rows)}
        if route == ("POST", "tokens", 1):
            return self.with_key(caller, "ops", body, self.p_token)
        if route == ("POST", "plans", 1):
            return self.with_key(caller, "ops", body, self.p_plan)
        raise Fail(404, "not_found", "no such route")

    def allow(self, caller, role):
        if caller != role:
            raise Fail(403, "forbidden", "not allowed")

    def readable_dep(self, caller, did):
        if caller.startswith("team:"):
            dep = self.deps.get(did)
            if dep is None or dep["team_id"] != caller[5:]:
                raise Fail(404, "not_found", "unknown deployment")
            return dep
        self.allow(caller, "ops")
        dep = self.deps.get(did)
        if dep is None:
            raise Fail(404, "not_found", "unknown deployment")
        return dep

    def with_key(self, caller, role, body, fn, path_id=None, exists=None):
        """Permission, path id, body; then the key, stale_time and state (inside fn)."""
        self.allow(caller, role)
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
            self.stale(raw["day"])
            status, payload = fn(raw, path_id, checked=checked)
            self.day = max(self.day, raw["day"])
        except Fail as f:
            status, payload = f.status, {"error": {"code": f.code, "message": f.message}}
        data = json.dumps(payload).encode()
        self.idem[(caller, key)] = (path, c, status, data)
        return "record", (path, c, status, data)

    # -- the posts: validate_only returns the checked values, else applies --
    def p_release(self, b, _pid, validate_only=False, checked=None):
        if validate_only:
            exact(b, ("package", "version", "day"))
            if not isinstance(b["package"], str) or not PACKAGE.fullmatch(b["package"]):
                raise bad("package")
            need_int(b, "day", 0)
            return ver(b["version"])
        pkg, text = b["package"], b["version"]
        if (pkg, text) in self.released:
            raise Fail(409, "already_released", "already released")
        self.released.add((pkg, text))
        rows = self.releases.setdefault(pkg, [])
        rows.append((checked, text))
        rows.sort()
        return 201, {"release": {"package": pkg, "version": text, "day": b["day"]}}

    def p_advisory(self, b, _pid, validate_only=False, checked=None):
        if validate_only:
            exact(b, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
            if not isinstance(b["advisory_id"], str) or not IDENT.fullmatch(b["advisory_id"]):
                raise bad("advisory_id")
            if not isinstance(b["package"], str) or not PACKAGE.fullmatch(b["package"]):
                raise bad("package")
            rs = b["ranges"]
            if not isinstance(rs, list) or not 1 <= len(rs) <= 10:
                raise bad("ranges")
            for r in rs:
                exact(r, ("introduced", "fixed"))
                lo = None if r["introduced"] is None else ver(r["introduced"])
                hi = None if r["fixed"] is None else ver(r["fixed"])
                if lo is not None and hi is not None and not lo < hi:
                    raise bad("range")
            need_int(b, "severity", 0, 100)
            need_int(b, "likelihood", 0, 1000)
            need_int(b, "day", 0)
            return None
        aid, pkg = b["advisory_id"], b["package"]
        if aid in self.advisories:
            raise Fail(409, "already_exists", "advisory exists")
        adv = {"advisory_id": aid, "package": pkg,
               "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                          for r in b["ranges"]],
               "severity": b["severity"], "likelihood": b["likelihood"],
               "published_day": b["day"], "exploited_day": None}
        self.advisories[aid] = adv
        self.by_package.setdefault(pkg, []).append(aid)
        for did, dep in self.deps.items():
            text = dep["packages"].get(pkg)
            if text is not None and inside(ver(text), adv["ranges"]):
                self.open[(did, aid)] = {
                    "deployment_id": did, "advisory_id": aid, "package": pkg, "version": text,
                    "opened_day": b["day"], "fix_by": self.fix_by(b["day"], b["severity"])}
        return 201, {"advisory": adv}

    def p_exploited(self, b, aid, validate_only=False, checked=None):
        if validate_only:
            exact(b, ("day",))
            need_int(b, "day", 0)
            return None
        adv = self.advisories[aid]
        if adv["exploited_day"] is not None:
            raise Fail(409, "already_exploited", "already flagged")
        adv["exploited_day"] = b["day"]
        return 200, {"advisory": adv}

    def p_scan(self, b, did, validate_only=False, checked=None):
        if validate_only:
            exact(b, ("day", "packages"))
            need_int(b, "day", 0)
            if not isinstance(b["packages"], list):
                raise bad("packages")
            seen = set()
            for p in b["packages"]:
                exact(p, ("package", "version"))
                if not isinstance(p["package"], str) or not PACKAGE.fullmatch(p["package"]):
                    raise bad("package")
                ver(p["version"])
                if p["package"] in seen:
                    raise bad("package listed twice")
                seen.add(p["package"])
            return None
        for p in b["packages"]:
            if (p["package"], p["version"]) not in self.released:
                raise Fail(409, "unknown_release", "not released")
        dep = self.deps[did]
        dep["packages"] = {p["package"]: p["version"] for p in b["packages"]}
        dep["last_scan_day"] = b["day"]
        self.refresh(did, b["day"])
        return 200, {"deployment": self.show_dep(dep)}

    def p_change(self, b, did, validate_only=False, checked=None):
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
        return 200, {"deployment": self.show_dep(dep)}

    def p_token(self, b, _pid, validate_only=False, checked=None):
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

    def p_plan(self, b, _pid, validate_only=False, checked=None):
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
        rows = sorted(k for k in self.open
                      if (only is None or k[0] == only)
                      and (team is None or self.deps[k[0]]["team_id"] == team)
                      and (after is None or k > after))
        page = rows[:limit]
        return 200, {"exposures": [self.show_exposure(self.open[k]) for k in page],
                     "has_more": len(rows) > limit}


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


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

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
