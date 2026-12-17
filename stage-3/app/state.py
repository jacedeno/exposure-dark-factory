"""The service's state and the mutations that change it.

Every mutation is an *operation*: a plain JSON object (`op`) that `State.apply` carries out
deterministically. A request is validated elsewhere, turned into an operation, applied, and the
operation is written to the log; restarting and importing replay the same operations. Nothing
here reads a clock or a random source.

A package is its ecosystem and its name together (`Package`). Versions are kept as the request
that gave them wrote them, and compared by their key in the package's ecosystem (`versions`).

The past (stage 3, "Reading the past"; D-57..D-63). Accepted requests never go back in time
(`stale_time`), so the fleet at the end of day D is what the operations up to the last one with
`day <= D` made. Three things keep it: every deployment's *views* (what it was from each day
on), every exposure *instance* with the day it opened and the day it closed, and, for every day
on which requests were accepted, the sorted list of exposures open at the end of it. All three
are rebuilt by replaying the log, so the past is as durable as the present.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field

from . import graph, rules, versions

FEED, SCANNER, OPS = "feed", "scanner", "ops"

Package = tuple[str, str]          # (ecosystem, name)


def team_caller(team_id: str) -> str:
    return f"team:{team_id}"


@dataclass(frozen=True)
class View:
    """What a deployment was from the end of `day` on, until its next view (D-61)."""
    day: int
    criticality: int
    windows: tuple[int, ...]
    packages: dict[Package, str]                 # -> version text as scanned
    last_scan_day: int | None
    via: dict[Package, tuple[str, ...]]          # D-55, from the scan


@dataclass
class Deployment:  # pylint: disable=too-many-instance-attributes
    deployment_id: str
    team_id: str
    criticality: int
    windows: list[int]
    packages: dict[Package, str] = field(default_factory=dict)   # -> version text as scanned
    last_scan_day: int | None = None
    via: dict[Package, tuple[str, ...]] = field(default_factory=dict)  # D-55, from the scan
    views: list[View] = field(default_factory=list)
    view_days: list[int] = field(default_factory=list)

    def __post_init__(self):
        self.keep_view(-1)

    def keep_view(self, day: int) -> None:
        """Remember the deployment as it now is, as it stands at the end of `day`."""
        view = View(day, self.criticality, tuple(self.windows), self.packages,
                    self.last_scan_day, self.via)
        if self.view_days and self.view_days[-1] == day:
            self.views[-1] = view
        else:
            self.views.append(view)
            self.view_days.append(day)

    def view_at(self, day: int) -> View:
        """The deployment as it stood at the end of `day`."""
        return self.views[bisect.bisect_right(self.view_days, day) - 1]

    def record(self, day: int | None = None) -> dict:
        """The deployment record, now or (D-61) as it stood at the end of `day`."""
        view = self.views[-1] if day is None else self.view_at(day)
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": view.criticality, "windows": list(view.windows),
                "packages": [{"ecosystem": p[0], "package": p[1], "version": view.packages[p]}
                             for p in sorted(view.packages)],
                "last_scan_day": view.last_scan_day}

    def in_window(self, day: int) -> bool:
        return day % 7 in self.windows


@dataclass
class Advisory:  # pylint: disable=too-many-instance-attributes
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list[dict]                 # as published: [{"introduced", "fixed"}]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None
    parsed: list[rules.Range] = field(default_factory=list)

    def __post_init__(self):
        self.parsed = [tuple(None if bound is None else versions.key(self.ecosystem, bound)
                             for bound in (r["introduced"], r["fixed"]))
                       for r in self.ranges]

    @property
    def key(self) -> Package:
        return self.ecosystem, self.package

    def contains(self, version: rules.Version) -> bool:
        return rules.inside(version, self.parsed)

    def record(self) -> dict:
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": [dict(r) for r in self.ranges],
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day}


@dataclass
class Exposure:  # pylint: disable=too-many-instance-attributes
    deployment_id: str
    advisory_id: str
    package: Package
    version: str                       # as the latest scan wrote it
    opened_day: int
    fix_by: int
    key: tuple[str, str]               # (deployment_id, advisory_id), one object per pair


@dataclass
class Completed:
    """A response kept for an idempotency key (spec §12)."""
    path: str
    body: str          # canonical JSON of the request body
    status: int
    response: str      # the response body as sent


@dataclass(frozen=True)
class Requirement:
    """A release's requirement (stage 3, D-50..D-53): a package of the release's own ecosystem
    and the range its version must lie in."""
    package: Package
    range: rules.Range

    def holds(self, version: rules.Version | None) -> bool:
        """Whether a deployment running the package at `version` (None: not at all) meets it."""
        introduced, fixed = self.range
        return version is not None and (introduced is None or version >= introduced) and \
            (fixed is None or version < fixed)


@dataclass
class Release:
    version: rules.Version             # the key in the package's ecosystem
    text: str                          # as released
    yanked: bool = False
    requires: tuple[Requirement, ...] = ()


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
        self.releases: dict[Package, list[rules.Version]] = {}    # sorted keys per package
        self.release_of: dict[tuple[Package, rules.Version], Release] = {}
        self.bounds: dict[Package, list[rules.Version]] = {}  # every range end required of it
        self.advisories: dict[str, Advisory] = {}
        self.advisories_of: dict[Package, list[str]] = {}
        self.exposures: dict[str, dict[str, Exposure]] = {d: {} for d in self.deployments}
        self.instances: dict[tuple[str, str], list[Exposure]] = {}   # oldest first
        self._keys: dict[tuple[str, str], tuple[str, str]] = {}
        self.ended_days: list[int] = []                  # days some request was accepted on,
        self.ended_orders: list[list[tuple[str, str]]] = []   # and what was open at their end
        self.floor = 0                                   # the oldest day `as_of` may name
        self._summaries: dict[int, dict] = {}
        self.plans: dict[int, dict] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}       # deployment -> (from, until)
        self.highest_day = 0
        self.completed: dict[tuple[str, str], Completed] = {}
        self._order: list[tuple[str, str]] | None = None

    # ---- callers ---------------------------------------------------------------------------

    def caller(self, token: str) -> str | None:
        return self.caller_of.get(token)

    # ---- queries ---------------------------------------------------------------------------

    def release(self, package: Package, version: rules.Version) -> Release | None:
        """The release of `package` that is the same version as `version`, if any."""
        return self.release_of.get((package, version))

    def running_release(self, deployment: Deployment, package: Package) -> Release:
        """The release of the version `deployment` runs of `package` (D-53); a scan names
        released versions only."""
        return self.release_of[(package, versions.key(package[0],
                                                       deployment.packages[package]))]

    def targets_newer(self, package: Package, version: rules.Version) -> list[Release]:
        """The releases of `package` a plan may upgrade to from `version`: newer than it and
        not yanked (spec §1 rule 3, stage 2 "Yanked releases"), oldest first."""
        known = self.releases.get(package, [])
        found = (self.release_of[(package, v)]
                 for v in known[bisect.bisect_right(known, version):])
        return [release for release in found if not release.yanked]

    def frozen(self, deployment_id: str, day: int) -> bool:
        """Whether a freeze of the deployment covers `day` (D-35)."""
        return any(start <= day <= until for start, until in self.freezes.get(deployment_id, ()))

    def exposure_order(self, day: int | None = None) -> list[tuple[str, str]]:
        """Every open exposure's (deployment_id, advisory_id), in list order (spec §9): now,
        or (D-60) at the end of `day`."""
        if day is not None and day < self.highest_day:
            return self.ended_orders[bisect.bisect_right(self.ended_days, day) - 1]
        if self._order is None:
            self._order = sorted(e.key for held in self.exposures.values()
                                 for e in held.values())
        return self._order

    def exposure(self, deployment_id: str, advisory_id: str,
                 day: int | None = None) -> Exposure:
        """The open exposure: now, or the instance open at the end of `day` (it must be in
        `exposure_order(day)`)."""
        if day is None or day >= self.highest_day:
            return self.exposures[deployment_id][advisory_id]
        found = self.instances[(deployment_id, advisory_id)]
        i = len(found) - 1
        while found[i].opened_day > day:
            i -= 1
        return found[i]

    def exposure_record(self, e: Exposure, day: int | None = None) -> dict:
        """The exposure record now, or (D-60) as it stood at the end of `day`."""
        day = self.highest_day if day is None else day
        advisory = self.advisories[e.advisory_id]
        view = self.deployments[e.deployment_id].view_at(day)
        return {"deployment_id": e.deployment_id, "advisory_id": e.advisory_id,
                "ecosystem": e.package[0], "package": e.package[1],
                "version": view.packages[e.package],
                "via": list(view.via.get(e.package, ())),
                "opened_day": e.opened_day, "fix_by": e.fix_by,
                "exploited": advisory.exploited_day is not None
                             and advisory.exploited_day <= day,
                "overdue": day > e.fix_by}

    def weight(self, e: Exposure, day: int) -> int:
        """The exposure's weight on `day` with the deployment's criticality now."""
        advisory = self.advisories[e.advisory_id]
        return rules.weight(self.deployments[e.deployment_id].criticality, advisory.severity,
                            advisory.exploited_day, day, e.fix_by)

    def summary(self, day: int | None = None) -> dict:
        """The summary now, or (D-61) as it stood at the end of `day`; a past day's summary
        never changes, so it is worked out once."""
        if day is None or day >= self.highest_day:
            return self._summary(self.highest_day)
        found = self._summaries.get(day)
        if found is None:
            found = self._summaries[day] = self._summary(day)
        return found

    def _summary(self, day: int) -> dict:
        opened, overdue, exploited, risk = 0, 0, 0, 0
        for deployment_id, advisory_id in self.exposure_order(day):
            e = self.exposure(deployment_id, advisory_id, day)
            advisory = self.advisories[e.advisory_id]
            criticality = self.deployments[deployment_id].view_at(day).criticality
            opened += 1
            overdue += day > e.fix_by
            exploited += advisory.exploited_day is not None and advisory.exploited_day <= day
            risk += rules.weight(criticality, advisory.severity, advisory.exploited_day, day,
                                 e.fix_by)
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}

    # ---- operations ------------------------------------------------------------------------

    def apply(self, op: dict) -> None:
        """Carry out one operation. Every operation carries the `day` it was accepted on."""
        if op["day"] > self.highest_day:            # the end of the highest day so far
            self.ended_days.append(self.highest_day)
            self.ended_orders.append(self.exposure_order())
        getattr(self, f"_op_{op['kind']}")(op)
        self.highest_day = max(self.highest_day, op["day"])

    def remember(self, caller: str, key: str, done: Completed) -> None:
        self.completed[(caller, key)] = done

    def _op_release(self, op: dict) -> None:
        package, text = (op["ecosystem"], op["package"]), op["version"]
        version = versions.key(package[0], text)
        bisect.insort(self.releases.setdefault(package, []), version)
        requires = tuple(Requirement((package[0], one["package"]), tuple(
            None if bound is None else versions.key(package[0], bound)
            for bound in (one["range"]["introduced"], one["range"]["fixed"])))
            for one in op.get("requires", ()))     # a stage-1 or stage-2 release requires nothing
        self.release_of[(package, version)] = Release(version, text, requires=requires)
        for requirement in requires:
            bounds = self.bounds.setdefault(requirement.package, [])
            for bound in requirement.range:
                at = bisect.bisect_left(bounds, bound) if bound is not None else None
                if at is not None and (at == len(bounds) or bounds[at] != bound):
                    bounds.insert(at, bound)

    def _op_advisory(self, op: dict) -> None:
        advisory = Advisory(op["advisory_id"], op["ecosystem"], op["package"], op["ranges"],
                            op["severity"], op["likelihood"], op["day"])
        self.advisories[advisory.advisory_id] = advisory
        self.advisories_of.setdefault(advisory.key, []).append(advisory.advisory_id)
        for deployment in self.deployments.values():
            running = deployment.packages.get(advisory.key)
            if running is not None and advisory.contains(versions.key(advisory.ecosystem,
                                                                      running)):
                self._open(deployment.deployment_id, advisory, running, op["day"])

    def _op_exploited(self, op: dict) -> None:
        self.advisories[op["advisory_id"]].exploited_day = op["day"]

    def _op_scan(self, op: dict) -> None:
        deployment = self.deployments[op["deployment_id"]]
        deployment.packages = {(e, p): v for e, p, v in op["packages"]}
        deployment.last_scan_day = op["day"]
        deployment.via = graph.via(graph.edges(deployment.packages, lambda p: (
            r.package for r in self.running_release(deployment, p).requires)))
        deployment.keep_view(op["day"])
        self._refresh(deployment, op["day"])

    def _op_change(self, op: dict) -> None:
        deployment = self.deployments[op["deployment_id"]]
        if op.get("criticality") is not None:
            deployment.criticality = op["criticality"]
        if op.get("windows") is not None:
            deployment.windows = list(op["windows"])
        deployment.keep_view(op["day"])

    def _op_token(self, op: dict) -> None:
        caller, token = op["caller"], op["token"]
        del self.caller_of[self.token_of[caller]]
        self.token_of[caller] = token
        self.caller_of[token] = caller
        self.used_tokens.add(token)

    def _op_yank(self, op: dict) -> None:
        package = (op["ecosystem"], op["package"])
        self.release_of[(package, versions.key(package[0], op["version"]))].yanked = True

    def _op_freeze(self, op: dict) -> None:
        self.freezes.setdefault(op["deployment_id"], []).append((op["from"], op["until"]))

    def _op_plan(self, op: dict) -> None:
        self.plans[op["day"]] = {"day": op["day"], "slots": op["slots"],
                                 "upgrades": [dict(u) for u in op["upgrades"]]}

    # ---- exposures -------------------------------------------------------------------------

    def _open(self, deployment_id: str, advisory: Advisory, running: str, day: int) -> None:
        key = self._keys.setdefault((deployment_id, advisory.advisory_id),
                                    (deployment_id, advisory.advisory_id))
        exposure = Exposure(deployment_id, advisory.advisory_id, advisory.key, running, day,
                            rules.fix_by(day, advisory.severity), key)
        self.exposures[deployment_id][advisory.advisory_id] = exposure
        self.instances.setdefault(key, []).append(exposure)
        self._order = None

    def _refresh(self, deployment: Deployment, day: int) -> None:
        """Open and close a deployment's exposures after a scan (spec §9, D-6). A version
        written another way is the same version: the exposure stays, with the new text."""
        holding: dict[str, tuple[Advisory, str]] = {}
        for package, running in deployment.packages.items():
            ids = self.advisories_of.get(package)
            if not ids:
                continue
            at = versions.key(package[0], running)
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
