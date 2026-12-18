"""The HTTP API without the transport: routing, the check order of spec §4, the caller table of
spec §5, idempotency (spec §12), durability (D-13), reads `as_of` a past day (stage 3, D-57,
D-58) and `known` (stage 4, D-88), late scans (D-84), amendments, withdrawals, late exploit
flags and acceptances (D-75..D-80, D-90) and state transfer (spec §13; stage-1, stage-2 and
stage-3 documents, D-40, D-70, D-71, D-89, D-94).

`Service.handle` takes a request and returns (status, body text or None). One lock serialises
every request, so reads always see a consistent state (D-17).

The state is many small objects that live as long as the service. After every change they are
moved out of the cyclic garbage collector's sight (`gc.freeze`): none of them form cycles, so
nothing is lost, and a full collection never has to walk the whole state while a request
waits (D-96).
"""
from __future__ import annotations

import bisect
import gc
import hashlib
import hmac
import json
import os
import sys
import threading
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import parse_qs, unquote, urlsplit

from . import planner, requests, rules, versions
from .dashboard import PAGE
from .errors import ApiError, conflict, fields, invalid, not_found
from .state import FEED, LATE, OPS, SCANNER, Completed, State, team_caller
from .store import Log, dumps

EXPORT_FORMAT = "exposure-export/4"
EXPORT_KEY = b"exposure stage-4 export signature key"
STAGE_3_FORMAT = "exposure-export/3"           # what the stage-3 service exports (D-94)
STAGE_3_KEY = b"exposure stage-3 export signature key"
STAGE_2_FORMAT = "exposure-export/2"           # what the stage-2 service exports (D-70)
STAGE_2_KEY = b"exposure stage-2 export signature key"
STAGE_1_FORMAT = "exposure-export/1"           # what the stage-1 service exports (D-40)
STAGE_1_KEY = b"exposure stage-1 export signature key"
KEYS = {EXPORT_FORMAT: EXPORT_KEY, STAGE_3_FORMAT: STAGE_3_KEY, STAGE_2_FORMAT: STAGE_2_KEY,
        STAGE_1_FORMAT: STAGE_1_KEY}
EMPTY = {"teams": [], "deployments": [], "feed_token": None, "scanner_token": None,
         "ops_token": None}
DEFAULT_LIMIT, MOST_LIMIT = 100, 500
DIGITS = 18              # longest number text read from a query: more is out of range anyway
TEAM = "team"            # the permission every team caller has


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _reject_constant(name):
    raise ValueError(f"{name} is not JSON")


def parse_json(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant)
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise invalid("the body is not JSON") from None


def build_state(base: dict, records: list[dict], floor: int = 0, known_floor: int = 0) -> State:
    """The state that `base` and the completed `records` make; `as_of` reads no day before
    `floor` (D-62), and neither a scan nor `known` names a day before `known_floor` (D-89)."""
    state = State(base)
    state.floor, state.known_floor = floor, known_floor
    for record in records:
        if record["op"] is not None:
            state.apply(record["op"])
        state.remember(record["caller"], record["key"], Completed(
            record["path"], record["body"], record["status"], record["response"]))
    return state


def signature(content, key: bytes = EXPORT_KEY) -> str:
    return hmac.new(key, canonical(content).encode(), hashlib.sha256).hexdigest()


def from_stage_1(records: list[dict]) -> list[dict]:
    """Stage-1 records with every package in `plain` (D-40). The responses they keep are
    untouched, so a repeat is answered exactly as stage 1 answered it."""
    return [{**record, "op": None if record["op"] is None else _plain_op(record["op"])}
            for record in records]


def _plain_op(op: dict) -> dict:
    plain = versions.PLAIN
    if op["kind"] in ("release", "advisory"):
        return {**op, "ecosystem": plain}
    if op["kind"] == "scan":
        return {**op, "packages": [[plain, package, version]
                                   for package, version in op["packages"]]}
    if op["kind"] == "plan":
        return {**op, "upgrades": [{"deployment_id": u["deployment_id"], "ecosystem": plain,
                                    "package": u["package"], "version": u["version"]}
                                   for u in op["upgrades"]]}
    return op


@dataclass
class Command:
    """A state-changing endpoint: who may call it, how its path ids and body are checked, and
    what it does once the request has passed every check up to the state."""
    allowed: str | tuple[str, ...]
    validate: Callable[..., dict]
    run: Callable[[State, str, list[str], dict], tuple[int, dict | None, dict]]
    path_check: Callable[[State, list[str]], None] | None = None
    in_context: bool = False          # `validate` also takes the state and the path ids
    late: int = 0                     # how many days below the highest `day` may be (D-84)


# ---- state checks and operations of each command -------------------------------------------

def _release(state: State, _caller, _ids, body):
    in_ecosystem = requests.ecosystem(body)
    if state.release((in_ecosystem, body["package"]),
                     versions.key(in_ecosystem, body["version"])) is not None:
        raise conflict("already_released", f"{in_ecosystem} {body['package']} "
                                           f"{body['version']} is released")
    op = {"kind": "release", "ecosystem": in_ecosystem, "package": body["package"],
          "version": body["version"], "day": body["day"],
          "requires": [{"package": one["package"],
                        "range": {"introduced": one["range"]["introduced"],
                                  "fixed": one["range"]["fixed"]}}
                       for one in body.get("requires", [])]}
    return 201, {"release": {k: op[k] for k in ("ecosystem", "package", "version", "day",
                                                "requires")}}, op


def _advisory(state: State, _caller, _ids, body):
    if body["advisory_id"] in state.advisories:
        raise conflict("already_exists", f"advisory {body['advisory_id']} exists")
    op = {"kind": "advisory", "advisory_id": body["advisory_id"],
          "ecosystem": requests.ecosystem(body),
          **{k: body[k] for k in ("package", "severity", "likelihood", "day")},
          "ranges": [{"introduced": r["introduced"], "fixed": r["fixed"]}
                     for r in body["ranges"]]}
    return 201, None, op


def _not_withdrawn(state: State, advisory_id: str):
    advisory = state.advisories[advisory_id]
    if advisory.withdrawn is not None:
        raise conflict("withdrawn", f"advisory {advisory_id} is withdrawn")
    return advisory


def _exploited(state: State, _caller, ids, body):
    """D-79, D-80: withdrawn, then already_exploited, then before_publication."""
    advisory = _not_withdrawn(state, ids[0])
    if advisory.exploited_day is not None:
        raise conflict("already_exploited", f"advisory {ids[0]} is already exploited")
    if "since" in body and body["since"] < advisory.published_day:
        raise conflict("before_publication", f"advisory {ids[0]} was published on day "
                                             f"{advisory.published_day}")
    return 200, None, {"kind": "exploited", "advisory_id": ids[0], "day": body["day"],
                       **({"since": body["since"]} if "since" in body else {})}


def _amendment_body(state: State, ids, body):
    return requests.amendment_body(body, state.advisories[ids[0]].ecosystem)


def _amendment(state: State, _caller, ids, body):
    _not_withdrawn(state, ids[0])
    op = {"kind": "amendment", "advisory_id": ids[0], "day": body["day"]}
    if "ranges" in body:
        op["ranges"] = [{"introduced": r["introduced"], "fixed": r["fixed"]}
                        for r in body["ranges"]]
    if "severity" in body:
        op["severity"] = body["severity"]
    return 200, None, op


def _withdrawal(state: State, _caller, ids, body):
    _not_withdrawn(state, ids[0])
    return 200, None, {"kind": "withdrawal", "advisory_id": ids[0], "day": body["day"]}


def _acceptance(state: State, caller, _ids, body):
    """D-90: the deployment (404), then an exposure to the advisory open now (409)."""
    deployment = state.deployments.get(body["deployment_id"])
    if deployment is None or (caller != OPS and team_caller(deployment.team_id) != caller):
        raise not_found(f"deployment {body['deployment_id']} is unknown")
    if body["advisory_id"] not in state.exposures[body["deployment_id"]]:
        raise conflict("not_exposed", f"deployment {body['deployment_id']} has no open "
                                      f"exposure to advisory {body['advisory_id']}")
    op = {"kind": "acceptance", **{k: body[k] for k in ("deployment_id", "advisory_id",
                                                        "until", "day")}}
    return 201, {"acceptance": {"deployment_id": body["deployment_id"],
                                "advisory_id": body["advisory_id"], "from": body["day"],
                                "until": body["until"]}}, op


def _scan(state: State, _caller, ids, body):
    packages = []
    for one in body["packages"]:
        in_ecosystem = requests.ecosystem(one)
        if state.release((in_ecosystem, one["package"]),
                         versions.key(in_ecosystem, one["version"])) is None:
            raise conflict("unknown_release", f"{in_ecosystem} {one['package']} "
                                              f"{one['version']} has not been released")
        packages.append([in_ecosystem, one["package"], one["version"]])
    return 200, None, {"kind": "scan", "deployment_id": ids[0], "packages": sorted(packages),
                       "day": body["day"]}


def _change(_state, _caller, ids, body):
    op = {"kind": "change", "deployment_id": ids[0], "day": body["day"],
          **{k: body[k] for k in ("criticality", "windows") if k in body}}
    return 200, None, op


def _token(state: State, _caller, _ids, body):
    if "team_id" in body:
        if body["team_id"] not in state.teams:
            raise not_found(f"team {body['team_id']} is unknown")
        caller, named = team_caller(body["team_id"]), {"team_id": body["team_id"]}
    else:
        caller, named = body["role"], {"role": body["role"]}
    if body["token"] in state.used_tokens:
        raise conflict("token_taken", "that token is or was held by a caller")
    op = {"kind": "token", "caller": caller, "token": body["token"], "day": body["day"]}
    return 200, {"token": {**named, "day": body["day"]}}, op


def _plan(state: State, _caller, _ids, body):
    if body["day"] in state.plans:
        raise conflict("already_planned", f"day {body['day']} already has a plan")
    upgrades = planner.make_plan(state, body["day"], body["slots"])
    op = {"kind": "plan", "day": body["day"], "slots": body["slots"], "upgrades": upgrades}
    return 201, {"plan": {"day": body["day"], "slots": body["slots"], "upgrades": upgrades}}, op


def _yank(state: State, _caller, _ids, body):
    package = (requests.ecosystem(body), body["package"])
    release = state.release(package, versions.key(package[0], body["version"]))
    if release is None:
        raise conflict("unknown_release", f"{package[0]} {package[1]} {body['version']} "
                                          "has not been released")
    if release.yanked:
        raise conflict("already_yanked", f"{package[0]} {package[1]} {release.text} "
                                         "is already yanked")
    op = {"kind": "yank", "ecosystem": package[0], "package": package[1],
          "version": release.text, "day": body["day"]}
    return 200, {"yank": {k: op[k] for k in ("ecosystem", "package", "version", "day")}}, op


def _freeze(state: State, caller, _ids, body):
    deployment = state.deployments.get(body["deployment_id"])
    if deployment is None or (caller != OPS and team_caller(deployment.team_id) != caller):
        raise not_found(f"deployment {body['deployment_id']} is unknown")
    op = {"kind": "freeze", **{k: body[k] for k in ("deployment_id", "from", "until", "day")}}
    return 201, {"freeze": {k: op[k] for k in ("deployment_id", "from", "until", "day")}}, op


def _known_deployment(state: State, ids):
    if ids[0] not in state.deployments:
        raise not_found(f"deployment {ids[0]} is unknown")


def _known_advisory(state: State, ids):
    if ids[0] not in state.advisories:
        raise not_found(f"advisory {ids[0]} is unknown")


COMMANDS = {
    ("releases",): Command(FEED, requests.release_body, _release),
    ("advisories",): Command(FEED, requests.advisory_body, _advisory),
    ("advisories", None, "exploited"): Command(FEED, requests.exploited_body, _exploited,
                                               _known_advisory),
    ("advisories", None, "amendments"): Command(FEED, _amendment_body, _amendment,
                                                _known_advisory, in_context=True),
    ("advisories", None, "withdrawal"): Command(FEED, requests.day_only, _withdrawal,
                                                _known_advisory),
    ("deployments", None, "scans"): Command(SCANNER, requests.scan_body, _scan,
                                            _known_deployment, late=LATE),
    ("deployments", None, "changes"): Command(OPS, requests.change_body, _change,
                                              _known_deployment),
    ("tokens",): Command(OPS, requests.token_body, _token),
    ("plans",): Command(OPS, requests.plan_body, _plan),
    ("yanks",): Command(FEED, requests.yank_body, _yank),
    ("freezes",): Command((TEAM, OPS), requests.freeze_body, _freeze),
    ("acceptances",): Command((TEAM, OPS), requests.acceptance_body, _acceptance),
}

READS = {
    ("deployments", None): (TEAM, OPS),
    ("exposures",): (TEAM, OPS),
    ("advisories", None): (OPS,),
    ("summary",): (OPS,),
}


def _match(table: dict, segments: list[str]):
    """The table entry whose shape `segments` has (None marks an id), and the ids."""
    for shape, entry in table.items():
        if len(shape) == len(segments) and all(s is None or s == g
                                               for s, g in zip(shape, segments)):
            return entry, [g for s, g in zip(shape, segments) if s is None]
    return None, []


def _collect() -> None:
    """After the whole state is replaced: free what the old one held, keep the new one out of
    the collector's sight."""
    gc.unfreeze()
    gc.collect()
    gc.freeze()


def _error(error: ApiError) -> tuple[int, str]:
    return error.status, dumps(error.body())


class Service:
    """The service's state behind one lock, kept on disk in `directory`."""

    def __init__(self, directory: str | os.PathLike):
        self.lock = threading.Lock()
        self.log = Log(directory)
        base, floor, known_floor, records = self.log.load()
        self.base = base if base is not None else EMPTY
        self.records = records
        self.state = build_state(self.base, records, floor, known_floor)
        gc.freeze()

    # ---- entry point -----------------------------------------------------------------------

    def handle(self, method: str, target: str, headers, raw: bytes) -> tuple[int, str | None]:
        parts = urlsplit(target)
        path = parts.path
        segments = [unquote(s) for s in path.strip("/").split("/")] if path != "/" else []
        if segments == ["dashboard"] and method == "GET":
            return 200, PAGE            # static: served without waiting for the state (D-46)
        try:
            with self.lock:
                return self._route(method, path, segments, parts.query, headers, raw)
        except ApiError as error:
            return _error(error)

    def _route(self, method, path, segments, query, headers, raw):
        if segments == ["health"] and method == "GET":
            return 200, dumps({"status": "ok"})
        if segments == ["dashboard"]:
            raise ApiError(405, "method_not_allowed", f"{method} is not allowed on {path}")
        if segments[:1] == ["_test"]:
            return self._test(method, segments[1:], raw)
        command, ids = _match(COMMANDS, segments)
        if command is not None and method == "POST":
            return self._command(command, ids, path, headers, raw)
        read, read_ids = _match(READS, segments)
        if read is not None and method == "GET":
            return self._read(segments[0], read, read_ids, query, headers)
        if command is not None or read is not None:
            raise ApiError(405, "method_not_allowed", f"{method} is not allowed on {path}")
        raise not_found(f"no such path {path}")

    # ---- callers ---------------------------------------------------------------------------

    def _caller(self, headers) -> str:
        value = headers.get("Authorization") or ""
        scheme, _, token = value.partition(" ")
        caller = self.state.caller(token) if scheme.lower() == "bearer" and token else None
        if caller is None:
            raise ApiError(401, "unauthenticated", "a known bearer token is required")
        return caller

    @staticmethod
    def _permit(caller: str, allowed) -> None:
        kind = TEAM if caller.startswith("team:") else caller
        if kind not in (allowed if isinstance(allowed, tuple) else (allowed,)):
            raise ApiError(403, "forbidden", "this caller may not make this call")

    # ---- state-changing requests -----------------------------------------------------------

    def _command(self, command: Command, ids, path, headers, raw):
        state = self.state
        caller = self._caller(headers)
        self._permit(caller, command.allowed)
        if command.path_check is not None:
            command.path_check(state, ids)
        body = parse_json(raw)
        body = command.validate(state, ids, body) if command.in_context \
            else command.validate(body)
        key = requests.idempotency_key(headers.get("Idempotency-Key"))
        body_text = canonical(body)

        done = state.completed.get((caller, key))
        if done is not None:
            if done.path != path or done.body != body_text:
                raise conflict("idempotency_key_reuse",
                               "this key was used with another request")
            return done.status, done.response

        op = None
        try:
            lowest = max(state.highest_day - command.late, state.known_floor) \
                if command.late else state.highest_day
            if body["day"] < lowest:
                raise conflict("stale_time", f"day {body['day']} is before day {lowest}")
            status, answer, op = command.run(state, caller, ids, body)
            state.apply(op)
            text = dumps(answer if answer is not None else self._answer(state, op))
        except ApiError as error:
            status, text = _error(error)
        record = {"caller": caller, "key": key, "path": path, "body": body_text,
                  "status": status, "response": text, "op": op if status < 300 else None}
        self._persist(record)
        state.remember(caller, key, Completed(path, body_text, status, text))
        gc.freeze()
        return status, text

    @staticmethod
    def _answer(state: State, op: dict) -> dict:
        if op["kind"] in ("advisory", "exploited", "amendment", "withdrawal"):
            return {"advisory": state.advisories[op["advisory_id"]].record()}
        return {"deployment": state.deployments[op["deployment_id"]].record()}

    def _persist(self, record: dict) -> None:
        try:
            self.log.append(record)
        except OSError as error:      # an answer that cannot be kept must not be sent
            print(f"cannot write the log: {error}", file=sys.stderr, flush=True)
            os._exit(1)
        self.records.append(record)

    # ---- reads -----------------------------------------------------------------------------

    def _read(self, what, allowed, ids, query, headers):
        caller = self._caller(headers)
        self._permit(caller, allowed)
        state = self.state
        query = parse_qs(query, keep_blank_values=True)
        if what == "deployments":
            self._visible_deployment(state, caller, ids[0])
            day = self._as_of(state, query)
            return 200, dumps({"deployment": state.deployments[ids[0]].record(day)})
        if what == "advisories":
            _known_advisory(state, ids)
            return 200, dumps({"advisory": state.advisories[ids[0]].record()})
        if what == "summary":
            day = self._as_of(state, query)
            return 200, dumps(state.view(day, self._known(state, query, day)).summary())
        return 200, dumps(self._exposures(state, caller, query))

    @staticmethod
    def _visible_deployment(state: State, caller: str, deployment_id: str) -> None:
        deployment = state.deployments.get(deployment_id)
        if deployment is None or (caller != OPS and team_caller(deployment.team_id) != caller):
            raise not_found(f"deployment {deployment_id} is unknown")

    def _exposures(self, state: State, caller: str, query: dict) -> dict:
        only = query.get("deployment_id", [None])[0]
        if only is not None:
            self._visible_deployment(state, caller, only)
        limit = self._limit(query.get("limit", [None])[0])
        after = self._after(query.get("after", [None])[0])
        in_ecosystem = self._ecosystem(query.get("ecosystem", [None])[0])
        day = self._as_of(state, query)
        view = state.view(day, self._known(state, query, day))

        held = view.held()
        start = 0
        if only is not None:
            start = bisect.bisect_left(held.keys, (only,))
        if after is not None:
            start = max(start, bisect.bisect_right(held.keys, after))
        rows = []
        for exposure in held.rows[start:]:
            if only is not None and exposure.deployment_id != only:
                break
            if caller != OPS and \
                    team_caller(state.deployments[exposure.deployment_id].team_id) != caller:
                continue
            if in_ecosystem is not None and exposure.package[0] != in_ecosystem:
                continue
            if len(rows) == limit:
                return {"exposures": rows, "has_more": True}
            rows.append(view.record(exposure))
        return {"exposures": rows, "has_more": False}

    @staticmethod
    def _limit(text: str | None) -> int:
        if text is None:
            return DEFAULT_LIMIT
        if not (text.isascii() and text.isdigit() and len(text) <= DIGITS) or \
                not 1 <= int(text) <= MOST_LIMIT:
            raise invalid("limit must be an integer 1..500")
        return int(text)

    @staticmethod
    def _as_of(state: State, query: dict) -> int | None:
        """The day `as_of` names (D-57): digits only, from the import floor (D-62) to the
        highest accepted day; None when the query has no `as_of`."""
        text = query.get("as_of", [None])[0]
        if text is None:
            return None
        if not (text.isascii() and text.isdigit() and len(text) <= DIGITS) or \
                not state.floor <= int(text) <= state.highest_day:
            raise invalid(f"as_of must be a day {state.floor}..{state.highest_day}")
        return int(text)

    @staticmethod
    def _known(state: State, query: dict, day: int | None) -> int | None:
        """The day `known` names (D-88): digits only, with `as_of`, from `as_of` and the
        import floor (D-89) to the highest accepted day; None when the query has none."""
        text = query.get("known", [None])[0]
        if text is None:
            return None
        lowest = max(day if day is not None else 0, state.known_floor)
        if day is None or not (text.isascii() and text.isdigit() and len(text) <= DIGITS) or \
                not lowest <= int(text) <= state.highest_day:
            raise invalid(f"known must come with as_of and be a day {lowest}.."
                          f"{state.highest_day}")
        return int(text)

    @staticmethod
    def _ecosystem(text: str | None) -> str | None:
        if text is not None and not versions.is_ecosystem(text):
            raise invalid(f"ecosystem must be one of {', '.join(versions.ECOSYSTEMS)}")
        return text

    @staticmethod
    def _after(text: str | None) -> tuple[str, str] | None:
        if text is None:
            return None
        parts = text.split("/")
        if len(parts) != 2 or not all(rules.is_id(p) for p in parts):
            raise invalid("after must be <deployment_id>/<advisory_id>")
        return parts[0], parts[1]

    # ---- the test endpoints ----------------------------------------------------------------

    def _test(self, method, segments, raw):
        if segments == ["reset"] and method == "POST":
            body = requests.reset_body(parse_json(raw))
            state = State(body)
            self.log.replace(body, [])
            self.base, self.records, self.state = body, [], state
            _collect()
            return 204, None
        if segments == ["export"] and method == "GET":
            content = {"base": self.base, "floor": self.state.floor,
                       "known_floor": self.state.known_floor, "records": self.records}
            return 200, dumps({"format": EXPORT_FORMAT, "content": content,
                               "signature": signature(content)})
        if segments == ["import"] and method == "POST":
            base, records, state = self._imported(parse_json(raw))
            self.log.replace(base, records, state.floor, state.known_floor)
            self.base, self.records, self.state = base, records, state
            _collect()
            return 204, None
        raise not_found("no such test endpoint")

    @staticmethod
    def _imported(document) -> tuple[dict, list, State]:
        """What an export of this service, or of the stage-1, stage-2 or stage-3 service,
        restores (D-40, D-70, D-71, D-94). An earlier stage's document keeps its records as they
        are: its responses repeat as they were sent, and neither a scan nor `known` names a day
        before its highest day (D-89). `as_of` reads nothing before the highest day of a
        stage-1 or stage-2 document (D-62), and keeps the floor a stage-3 document carries."""
        fields(document, {"format", "content", "signature"})
        key = KEYS.get(document["format"]) if isinstance(document["format"], str) else None
        if key is None or not isinstance(document["signature"], str) \
                or not hmac.compare_digest(document["signature"],
                                           signature(document["content"], key)):
            raise invalid("this is not an export of this service")
        content = document["content"]
        try:
            if document["format"] == EXPORT_FORMAT:
                fields(content, {"base", "floor", "known_floor", "records"})
                records = content["records"]
                state = build_state(content["base"], records, content["floor"],
                                    content["known_floor"])
            elif document["format"] == STAGE_3_FORMAT:
                fields(content, {"base", "floor", "records"})
                records = content["records"]
                state = build_state(content["base"], records, content["floor"])
                state.known_floor = state.highest_day
            else:
                fields(content, {"base", "records"})
                records = content["records"]
                if document["format"] == STAGE_1_FORMAT:
                    records = from_stage_1(records)
                state = build_state(content["base"], records)
                state.floor = state.known_floor = state.highest_day
        except Exception:  # pylint: disable=broad-exception-caught
            raise invalid("the export does not restore a state") from None
        return content["base"], records, state
