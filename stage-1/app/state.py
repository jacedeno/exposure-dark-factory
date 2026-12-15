"""The service's state and the mutations that change it.

Every mutation is an *operation*: a plain JSON object (`op`) that `State.apply` carries out
deterministically. A request is validated elsewhere, turned into an operation, applied, and the
operation is written to the log; restarting and importing replay the same operations. Nothing
here reads a clock or a random source.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field

from . import rules

FEED, SCANNER, OPS = "feed", "scanner", "ops"


def team_caller(team_id: str) -> str:
    return f"team:{team_id}"


@dataclass
class Deployment:
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[str, str] = field(default_factory=dict)   # package -> version text
    last_scan_day: int | None = None

    def record(self) -> dict:
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": self.criticality, "windows": list(self.windows),
                "packages": [{"package": p, "version": self.packages[p]}
                             for p in sorted(self.packages)],
                "last_scan_day": self.last_scan_day}

    def in_window(self, day: int) -> bool:
        return day % 7 in self.windows


@dataclass
class Advisory:
    advisory_id: str
    package: str
    ranges: list[dict]                 # as published: [{"introduced", "fixed"}]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None
    parsed: list[rules.Range] = field(default_factory=list)

    def __post_init__(self):
        self.parsed = [(rules.parse_version(r["introduced"]) if r["introduced"] else None,
                        rules.parse_version(r["fixed"]) if r["fixed"] else None)
                       for r in self.ranges]

    def contains(self, version: rules.Version) -> bool:
        return rules.inside(version, self.parsed)

    def record(self) -> dict:
        return {"advisory_id": self.advisory_id, "package": self.package,
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


@dataclass
class Exposure:
    deployment_id: str
    advisory_id: str
    package: str
    version: str
    opened_day: int
    fix_by: int


@dataclass
class Completed:
    """A response kept for an idempotency key (spec §12)."""
    path: str
    body: str          # canonical JSON of the request body
    status: int
    response: str      # the response body as sent


class State:  # pylint: disable=too-many-instance-attributes
    """Everything the service has been told, and what follows from it."""

    def __init__(self, reset: dict):
        self.teams = {t["team_id"]: t["token"] for t in reset["teams"]}
        self.deployments = {d["deployment_id"]: Deployment(
            d["deployment_id"], d["team_id"], d["criticality"], list(d["windows"]))
            for d in reset["deployments"]}
        self.token_of = {FEED: reset["feed_token"], SCANNER: reset["scanner_token"],
                         OPS: reset["ops_token"],
                         **{team_caller(t): token for t, token in self.teams.items()}}
        self.caller_of = {token: caller for caller, token in self.token_of.items()}
        self.used_tokens = set(self.caller_of)
        self.releases: dict[str, list[tuple[rules.Version, str]]] = {}   # sorted per package
        self.released: set[tuple[str, str]] = set()
        self.advisories: dict[str, Advisory] = {}
        self.advisories_of: dict[str, list[str]] = {}   # package -> advisory ids
        self.exposures: dict[str, dict[str, Exposure]] = {d: {} for d in self.deployments}
        self.plans: dict[int, dict] = {}
        self.highest_day = 0
        self.completed: dict[tuple[str, str], Completed] = {}
        self._order: list[tuple[str, str]] | None = None

    # ---- callers ---------------------------------------------------------------------------

    def caller(self, token: str) -> str | None:
        return self.caller_of.get(token)

    # ---- queries ---------------------------------------------------------------------------

    def is_released(self, package: str, version: str) -> bool:
        return (package, version) in self.released

    def releases_newer(self, package: str, version: rules.Version) -> list[tuple]:
        """Released versions of `package` newer than `version`, oldest first."""
        known = self.releases.get(package, [])
        return known[bisect.bisect_right(known, (version, "\U0010ffff")):]

    def exposure_order(self) -> list[tuple[str, str]]:
        """Every open exposure's (deployment_id, advisory_id), in list order (spec §9)."""
        if self._order is None:
            self._order = sorted((d, a) for d, held in self.exposures.items() for a in held)
        return self._order

    def exposure(self, deployment_id: str, advisory_id: str) -> Exposure:
        return self.exposures[deployment_id][advisory_id]

    def exposure_record(self, e: Exposure) -> dict:
        advisory = self.advisories[e.advisory_id]
        return {"deployment_id": e.deployment_id, "advisory_id": e.advisory_id,
                "package": e.package, "version": e.version, "opened_day": e.opened_day,
                "fix_by": e.fix_by, "exploited": advisory.exploited_day is not None,
                "overdue": self.highest_day > e.fix_by}

    def weight(self, e: Exposure, day: int) -> int:
        advisory = self.advisories[e.advisory_id]
        return rules.weight(self.deployments[e.deployment_id].criticality, advisory.severity,
                            advisory.exploited_day, day, e.fix_by)

    def summary(self) -> dict:
        day, opened, overdue, exploited, risk = self.highest_day, 0, 0, 0, 0
        for held in self.exposures.values():
            for e in held.values():
                opened += 1
                overdue += day > e.fix_by
                exploited += self.advisories[e.advisory_id].exploited_day is not None
                risk += self.weight(e, day)
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    # ---- operations ------------------------------------------------------------------------

    def apply(self, op: dict) -> None:
        """Carry out one operation. Every operation carries the `day` it was accepted on."""
        getattr(self, f"_op_{op['kind']}")(op)
        self.highest_day = max(self.highest_day, op["day"])

    def remember(self, caller: str, key: str, done: Completed) -> None:
        self.completed[(caller, key)] = done

    def _op_release(self, op: dict) -> None:
        package, text = op["package"], op["version"]
        bisect.insort(self.releases.setdefault(package, []), (rules.parse_version(text), text))
        self.released.add((package, text))

    def _op_advisory(self, op: dict) -> None:
        advisory = Advisory(op["advisory_id"], op["package"], op["ranges"], op["severity"],
                            op["likelihood"], op["day"])
        self.advisories[advisory.advisory_id] = advisory
        self.advisories_of.setdefault(advisory.package, []).append(advisory.advisory_id)
        for deployment in self.deployments.values():
            running = deployment.packages.get(advisory.package)
            if running is not None and advisory.contains(rules.parse_version(running)):
                self._open(deployment.deployment_id, advisory, running, op["day"])

    def _op_exploited(self, op: dict) -> None:
        self.advisories[op["advisory_id"]].exploited_day = op["day"]

    def _op_scan(self, op: dict) -> None:
        deployment = self.deployments[op["deployment_id"]]
        deployment.packages = {p: v for p, v in op["packages"]}
        deployment.last_scan_day = op["day"]
        self._refresh(deployment, op["day"])

    def _op_change(self, op: dict) -> None:
        deployment = self.deployments[op["deployment_id"]]
        if op.get("criticality") is not None:
            deployment.criticality = op["criticality"]
        if op.get("windows") is not None:
            deployment.windows = list(op["windows"])

    def _op_token(self, op: dict) -> None:
        caller, token = op["caller"], op["token"]
        del self.caller_of[self.token_of[caller]]
        self.token_of[caller] = token
        self.caller_of[token] = caller
        self.used_tokens.add(token)

    def _op_plan(self, op: dict) -> None:
        self.plans[op["day"]] = {"day": op["day"], "slots": op["slots"],
                                 "upgrades": [dict(u) for u in op["upgrades"]]}

    # ---- exposures -------------------------------------------------------------------------

    def _open(self, deployment_id: str, advisory: Advisory, running: str, day: int) -> None:
        self.exposures[deployment_id][advisory.advisory_id] = Exposure(
            deployment_id, advisory.advisory_id, advisory.package, running, day,
            rules.fix_by(day, advisory.severity))
        self._order = None

    def _refresh(self, deployment: Deployment, day: int) -> None:
        """Open and close a deployment's exposures after a scan (spec §9, D-6)."""
        holding: dict[str, tuple[Advisory, str]] = {}
        for package, running in deployment.packages.items():
            ids = self.advisories_of.get(package)
            if not ids:
                continue
            at = rules.parse_version(running)
            for advisory_id in ids:
                advisory = self.advisories[advisory_id]
                if advisory.contains(at):
                    holding[advisory_id] = (advisory, running)
        held = self.exposures[deployment.deployment_id]
        for advisory_id in [a for a in held if a not in holding]:
            del held[advisory_id]
            self._order = None
        for advisory_id, (advisory, running) in holding.items():
            if advisory_id in held:
                held[advisory_id].version = running
            else:
                self._open(deployment.deployment_id, advisory, running, day)
