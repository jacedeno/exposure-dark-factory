"""The service's state and the mutations that change it.

Every mutation is an *operation*: a plain JSON object (`op`) that `State.apply` carries out
deterministically. A request is validated elsewhere, turned into an operation, applied, and the
operation is written to the log; restarting and importing replay the same operations. Nothing
here reads a clock or a random source.

A package is its ecosystem and its name together (`Package`). Versions are kept as the request
that gave them wrote them, and compared by their key in the package's ecosystem (`versions`).

The timeline (stage 4, "Exposures over time"; D-81..D-87). Every applied operation has a
*moment*: its `day` and its sequence number (the order it was accepted in). Only scans may be
accepted with a `day` below the highest accepted day (D-84), so only scans are put into the
past. A deployment keeps every scan in moment order and runs, at a moment, what the last one up
to it reported; an advisory keeps its publication and every amendment (`Revision`) and its
withdrawal. An *exposure* is one maximal run of moments in which a deployment runs the
advisory's package at a version its ranges hold (`Exposure`, `runs`); every pair keeps its
exposures (`instances`), and those holding at the latest moment are the open ones
(`exposures`). A request at the latest moment changes them in place; a late scan works out the
deployment's exposures again from its scans, so opened days may move and exposures may split,
merge, appear or vanish ("as known now").

Reading a day (`View`): day `r` shows what held at the end of `r` (after its last moment), with
the severity, criticality and acceptances of then. With `known` (D-88), the read leaves out
every request accepted from the first one with a `day` greater than `known` on: of those, only
late scans and exploit flags can say anything about a day up to `known`, so the view works out
again the exposures of the deployments such scans touch and ignores such flags.
"""
from __future__ import annotations

import bisect
import heapq
from collections import OrderedDict
from dataclasses import dataclass, field

from . import graph, rules, versions

FEED, SCANNER, OPS = "feed", "scanner", "ops"
LATE = 14                          # how many days below the highest a scan may be dated (D-84)
END = 1 << 62                      # a sequence number after every request: (day, END) ends day
KEPT_KNOWN = 64                    # `known` reads kept worked out (they never change)

Package = tuple[str, str]          # (ecosystem, name)
Moment = tuple[int, int]           # (day, sequence number)


def team_caller(team_id: str) -> str:
    return f"team:{team_id}"


@dataclass(frozen=True)
class Scan:
    """What a scan reported, from its moment on until the deployment's next scan."""
    day: int
    seq: int
    packages: dict[Package, str]                 # -> version text as scanned
    keys: dict[Package, rules.Version]           # -> the version's key
    via: dict[Package, tuple[str, ...]]          # D-55, from the scan

    @property
    def moment(self) -> Moment:
        return self.day, self.seq


@dataclass(frozen=True)
class Setting:
    """A deployment's criticality and windows from a moment on (changes are never late)."""
    day: int
    criticality: int
    windows: tuple[int, ...]


class Deployment:
    """A deployment: its settings and its scans, both in moment order."""

    def __init__(self, deployment_id: str, team_id: str, criticality: int, windows):
        self.deployment_id, self.team_id = deployment_id, team_id
        self.settings = [Setting(-1, criticality, tuple(windows))]
        self.setting_days = [-1]
        self.scans: list[Scan] = []
        self.scan_moments: list[Moment] = []
        self.ever: set[Package] = set()          # every package any scan reported

    # ---- now -----------------------------------------------------------------------------

    @property
    def criticality(self) -> int:
        return self.settings[-1].criticality

    @property
    def windows(self) -> tuple[int, ...]:
        return self.settings[-1].windows

    @property
    def latest(self) -> Scan | None:
        return self.scans[-1] if self.scans else None

    @property
    def packages(self) -> dict[Package, str]:
        return self.scans[-1].packages if self.scans else {}

    def in_window(self, day: int) -> bool:
        return day % 7 in self.windows

    # ---- the past ------------------------------------------------------------------------

    def setting_at(self, day: int) -> Setting:
        """The settings at the end of `day`."""
        return self.settings[bisect.bisect_right(self.setting_days, day) - 1]

    def scan_at(self, day: int, cutoff: int | None = None) -> Scan | None:
        """The scan the deployment ran at the end of `day`: the last in moment order with a
        day up to `day` (and, with `cutoff`, accepted before request `cutoff`)."""
        i = bisect.bisect_right(self.scan_moments, (day, END)) - 1
        while cutoff is not None and i >= 0 and self.scans[i].seq >= cutoff:
            i -= 1
        return self.scans[i] if i >= 0 else None

    def record(self, day: int | None = None) -> dict:
        """The deployment record, now or (D-86) as it stood at the end of `day`."""
        if day is None:
            setting, scan = self.settings[-1], self.latest
        else:
            setting, scan = self.setting_at(day), self.scan_at(day)
        packages = scan.packages if scan is not None else {}
        return {"deployment_id": self.deployment_id, "team_id": self.team_id,
                "criticality": setting.criticality, "windows": list(setting.windows),
                "packages": [{"ecosystem": p[0], "package": p[1], "version": packages[p]}
                             for p in sorted(packages)],
                "last_scan_day": scan.day if scan is not None else None}

    # ---- changes -------------------------------------------------------------------------

    def add_scan(self, scan: Scan) -> None:
        at = bisect.bisect_right(self.scan_moments, scan.moment)
        self.scans.insert(at, scan)
        self.scan_moments.insert(at, scan.moment)
        self.ever.update(scan.packages)

    def change(self, day: int, criticality: int | None, windows) -> None:
        now = self.settings[-1]
        setting = Setting(day, now.criticality if criticality is None else criticality,
                          now.windows if windows is None else tuple(windows))
        if self.setting_days[-1] == day:
            self.settings[-1] = setting
        else:
            self.settings.append(setting)
            self.setting_days.append(day)


@dataclass(frozen=True)
class Revision:
    """An advisory's ranges and severity from a moment on: its publication or an amendment."""
    day: int
    seq: int
    ranges: tuple[dict, ...]           # as the request wrote them
    parsed: tuple[rules.Range, ...]
    severity: int

    @property
    def moment(self) -> Moment:
        return self.day, self.seq


class Advisory:  # pylint: disable=too-many-instance-attributes
    """An advisory: its revisions in moment order, its withdrawal and its exploit flag."""

    def __init__(self, advisory_id: str, ecosystem: str, package: str, likelihood: int):
        self.advisory_id, self.ecosystem, self.package = advisory_id, ecosystem, package
        self.likelihood = likelihood
        self.revisions: list[Revision] = []
        self.revision_days: list[int] = []
        self.withdrawn: Moment | None = None
        self.exploited_day: int | None = None
        self.flag_day: int | None = None         # the day the flag was accepted (D-80)

    @property
    def key(self) -> Package:
        return self.ecosystem, self.package

    def revise(self, day: int, seq: int, ranges: list[dict] | None, severity: int | None):
        """Publish (the first call) or amend: missing values stay as they were."""
        if ranges is None:
            ranges, parsed = self.revisions[-1].ranges, self.revisions[-1].parsed
        else:
            ranges = tuple({"introduced": r["introduced"], "fixed": r["fixed"]} for r in ranges)
            parsed = tuple(tuple(None if bound is None else versions.key(self.ecosystem, bound)
                                 for bound in (r["introduced"], r["fixed"])) for r in ranges)
        severity = self.revisions[-1].severity if severity is None else severity
        self.revisions.append(Revision(day, seq, ranges, parsed, severity))
        self.revision_days.append(day)

    @property
    def severity(self) -> int:
        return self.revisions[-1].severity

    @property
    def published_day(self) -> int:
        return self.revisions[0].day

    def contains(self, version: rules.Version) -> bool:
        """Whether the advisory, as it stands now, exposes `version`."""
        return self.withdrawn is None and rules.inside(version, self.revisions[-1].parsed)

    def severity_on(self, day: int) -> int:
        """The severity at the end of `day` (its publication's before it)."""
        return self.revisions[max(0, bisect.bisect_right(self.revision_days, day) - 1)].severity

    def exploited_on(self, day: int, known: int | None = None) -> bool:
        """Whether it is exploited on `day` (D-80); with `known`, only a flag accepted by
        then counts."""
        return self.exploited_day is not None and self.exploited_day <= day and \
            (known is None or self.flag_day <= known)

    def events(self):
        """(moment, revision or None for the withdrawal), in moment order."""
        found = [(r.moment, r) for r in self.revisions]
        if self.withdrawn is not None:
            found.append((self.withdrawn, None))
        return found

    def record(self) -> dict:
        last = self.revisions[-1]
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": [dict(r) for r in last.ranges],
                "severity": last.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day,
                "amended_day": last.day if len(self.revisions) > 1 else None,
                "withdrawn_day": self.withdrawn[0] if self.withdrawn is not None else None}


@dataclass(eq=False)
class Exposure:
    """One exposure: a maximal run of moments in which rule 2 holds for the pair (D-82)."""
    deployment_id: str
    advisory_id: str
    package: Package
    opened: Moment
    closed: Moment | None = None

    @property
    def key(self) -> tuple[str, str]:
        return self.deployment_id, self.advisory_id

    @property
    def opened_day(self) -> int:
        return self.opened[0]

    def holds_on(self, day: int) -> bool:
        """Whether it holds at the end of `day`."""
        return self.opened[0] <= day and (self.closed is None or self.closed[0] > day)


Timeline = list[tuple[Moment, "rules.Version | None"]]


def timelines(scans: list[Scan]) -> dict[Package, Timeline]:
    """For every package the scans (in moment order) report, the moments at which the version
    the deployment runs of it changes, and the version from then on (None: not at all)."""
    found: dict[Package, Timeline] = {}
    for package in {p for s in scans for p in s.keys}:
        changes, last = [], None
        for scan in scans:
            version = scan.keys.get(package)
            if version != last:
                changes.append((scan.moment, version))
                last = version
        found[package] = changes
    return found


def runs(deployment_id: str, timeline: Timeline, advisory: Advisory) -> list[Exposure]:
    """The exposures to `advisory` of a deployment whose versions of the advisory's package
    change as `timeline` says, oldest first: rule 2 is worked out after every moment at which
    either changes."""
    package, found = advisory.key, []
    version, revision, holding = None, None, False
    merged = heapq.merge(((moment, (v,)) for moment, v in timeline), advisory.events(),
                         key=lambda event: event[0])
    for moment, what in merged:
        if isinstance(what, tuple):
            version = what[0]
        else:
            revision = what
        now = version is not None and revision is not None and \
            rules.inside(version, revision.parsed)
        if now != holding:
            if now:
                found.append(Exposure(deployment_id, advisory.advisory_id, package, moment))
            else:
                found[-1].closed = moment
            holding = now
    return found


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


@dataclass
class Held:
    """The exposures holding at the end of a day, in list order (spec §9), and their keys."""
    rows: list[Exposure]
    keys: list[tuple[str, str]] = field(default_factory=list)

    def __post_init__(self):
        self.keys = [e.key for e in self.rows]


class State:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Everything the service has been told, and what follows from it."""

    def __init__(self, reset: dict):
        self.teams = {t["team_id"]: t["token"] for t in reset["teams"]}
        self.deployments = {d["deployment_id"]: Deployment(
            d["deployment_id"], d["team_id"], d["criticality"], d["windows"])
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
        self.acceptances: dict[tuple[str, str], list[tuple[int, int]]] = {}  # (from, until)
        self.floor = 0                                   # the oldest day `as_of` may name
        self.known_floor = 0                             # ... a scan or `known` may (D-89)
        self.plans: dict[int, dict] = {}
        self.freezes: dict[str, list[tuple[int, int]]] = {}       # deployment -> (from, until)
        self.highest_day = 0
        self.seq = 0                                     # operations applied so far
        self.top_days: list[int] = []                    # the highest day after each one
        self.late: list[tuple[int, int, str]] = []       # (seq, day, deployment) of late scans
        self.completed: dict[tuple[str, str], Completed] = {}
        self._held: dict[int, Held] = {}
        self._summaries: dict[int, dict] = {}
        self._known: OrderedDict[tuple, object] = OrderedDict()

    # ---- callers ---------------------------------------------------------------------------

    def caller(self, token: str) -> str | None:
        return self.caller_of.get(token)

    # ---- queries ---------------------------------------------------------------------------

    def release(self, package: Package, version: rules.Version) -> Release | None:
        """The release of `package` that is the same version as `version`, if any."""
        return self.release_of.get((package, version))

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

    def accepted_until(self, key: tuple[str, str], day: int) -> int | None:
        """The highest `until` of the pair's acceptances covering `day` (D-91), or None."""
        return max((until for start, until in self.acceptances.get(key, ())
                    if start <= day <= until), default=None)

    def due(self, e: Exposure, day: int) -> int:
        """The exposure's fix-by day read on `day` (D-83)."""
        return rules.fix_by(e.opened_day, self.advisories[e.advisory_id].severity_on(day))

    def held(self, day: int) -> Held:
        """The exposures holding at the end of `day` as known now, in list order."""
        found = self._held.get(day)
        if found is None:
            if day >= self.highest_day:
                rows = [e for d in sorted(self.exposures)
                        for _, e in sorted(self.exposures[d].items())]
            else:
                rows = sorted((e for found_runs in self.instances.values()
                               for e in found_runs if e.holds_on(day)), key=lambda e: e.key)
            found = self._held[day] = Held(rows)
        return found

    def summary(self, day: int, work_out) -> dict:
        """The summary of `day` as known now, worked out (by `work_out`) once."""
        found = self._summaries.get(day)
        if found is None:
            found = self._summaries[day] = work_out()
        return found

    def known(self, what: tuple, work_out):
        """A read of a day as known at the end of an earlier day than the highest: what the
        requests before a fixed one said, so it never changes and is worked out once (the
        latest `KEPT_KNOWN` of them are kept)."""
        found = self._known.get(what)
        if found is None:
            found = self._known[what] = work_out()
            if len(self._known) > KEPT_KNOWN:
                self._known.popitem(last=False)
        else:
            self._known.move_to_end(what)
        return found

    def cutoff(self, known: int) -> int:
        """The sequence number of the first request accepted with a day after `known`."""
        return bisect.bisect_right(self.top_days, known)

    def view(self, day: int | None = None, known: int | None = None) -> View:
        return View(self, self.highest_day if day is None else day, known)

    # ---- operations ------------------------------------------------------------------------

    def apply(self, op: dict) -> None:
        """Carry out one operation. Every operation carries the `day` it was accepted on."""
        seq = self.seq
        getattr(self, f"_op_{op['kind']}")(op, seq)
        self.seq += 1
        self.highest_day = max(self.highest_day, op["day"])
        self.top_days.append(self.highest_day)
        self._forget(min(op["day"], op.get("since", op["day"])))

    def _forget(self, day: int) -> None:
        """Drop what was worked out for `day` and later."""
        for cache in (self._held, self._summaries):
            for gone in [d for d in cache if d >= day]:
                del cache[gone]

    def remember(self, caller: str, key: str, done: Completed) -> None:
        self.completed[(caller, key)] = done

    def _op_release(self, op: dict, _seq: int) -> None:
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

    def _op_advisory(self, op: dict, seq: int) -> None:
        advisory = Advisory(op["advisory_id"], op["ecosystem"], op["package"], op["likelihood"])
        advisory.revise(op["day"], seq, op["ranges"], op["severity"])
        self.advisories[advisory.advisory_id] = advisory
        self.advisories_of.setdefault(advisory.key, []).append(advisory.advisory_id)
        self._settle(advisory, (op["day"], seq))

    def _op_amendment(self, op: dict, seq: int) -> None:
        advisory = self.advisories[op["advisory_id"]]
        advisory.revise(op["day"], seq, op.get("ranges"), op.get("severity"))
        if op.get("ranges") is not None:
            self._settle(advisory, (op["day"], seq))

    def _op_withdrawal(self, op: dict, seq: int) -> None:
        advisory = self.advisories[op["advisory_id"]]
        advisory.withdrawn = (op["day"], seq)
        self._settle(advisory, advisory.withdrawn)

    def _op_exploited(self, op: dict, _seq: int) -> None:
        advisory = self.advisories[op["advisory_id"]]
        advisory.exploited_day = op.get("since", op["day"])
        advisory.flag_day = op["day"]

    def _op_scan(self, op: dict, seq: int) -> None:
        deployment = self.deployments[op["deployment_id"]]
        packages = {(e, p): v for e, p, v in op["packages"]}
        keys = {p: versions.key(p[0], v) for p, v in packages.items()}
        via = graph.via(graph.edges(packages, lambda p: (
            r.package for r in self.release_of[(p, keys[p])].requires)))
        deployment.add_scan(Scan(op["day"], seq, packages, keys, via))
        if op["day"] >= self.highest_day:            # the latest moment: change in place
            self._refresh(deployment, (op["day"], seq))
        else:                                        # into the past: work it out again
            self.late.append((seq, op["day"], deployment.deployment_id))
            self._rebuild(deployment)

    def _op_change(self, op: dict, _seq: int) -> None:
        self.deployments[op["deployment_id"]].change(op["day"], op.get("criticality"),
                                                     op.get("windows"))

    def _op_token(self, op: dict, _seq: int) -> None:
        caller, token = op["caller"], op["token"]
        del self.caller_of[self.token_of[caller]]
        self.token_of[caller] = token
        self.caller_of[token] = caller
        self.used_tokens.add(token)

    def _op_yank(self, op: dict, _seq: int) -> None:
        package = (op["ecosystem"], op["package"])
        self.release_of[(package, versions.key(package[0], op["version"]))].yanked = True

    def _op_freeze(self, op: dict, _seq: int) -> None:
        self.freezes.setdefault(op["deployment_id"], []).append((op["from"], op["until"]))

    def _op_acceptance(self, op: dict, _seq: int) -> None:
        self.acceptances.setdefault((op["deployment_id"], op["advisory_id"]), []).append(
            (op["day"], op["until"]))

    def _op_plan(self, op: dict, _seq: int) -> None:
        self.plans[op["day"]] = {"day": op["day"], "slots": op["slots"],
                                 "upgrades": [dict(u) for u in op["upgrades"]]}

    # ---- exposures -------------------------------------------------------------------------

    def _open(self, deployment_id: str, advisory: Advisory, moment: Moment) -> None:
        exposure = Exposure(deployment_id, advisory.advisory_id, advisory.key, moment)
        self.exposures[deployment_id][advisory.advisory_id] = exposure
        self.instances.setdefault(exposure.key, []).append(exposure)

    def _close(self, deployment_id: str, advisory_id: str, moment: Moment) -> None:
        self.exposures[deployment_id].pop(advisory_id).closed = moment

    def _settle(self, advisory: Advisory, moment: Moment) -> None:
        """After a change of the advisory at the latest moment: open and close its exposures
        on every deployment as it now runs (D-78)."""
        for deployment_id, deployment in self.deployments.items():
            running = deployment.latest.keys.get(advisory.key) if deployment.scans else None
            holds = running is not None and advisory.contains(running)
            held = advisory.advisory_id in self.exposures[deployment_id]
            if holds and not held:
                self._open(deployment_id, advisory, moment)
            elif held and not holds:
                self._close(deployment_id, advisory.advisory_id, moment)

    def _refresh(self, deployment: Deployment, moment: Moment) -> None:
        """Open and close a deployment's exposures after a scan at the latest moment (spec
        §9, D-6). A version written another way is the same version: the exposure stays."""
        holding = set()
        for package, at in deployment.latest.keys.items():
            for advisory_id in self.advisories_of.get(package, ()):
                if self.advisories[advisory_id].contains(at):
                    holding.add(advisory_id)
        held = self.exposures[deployment.deployment_id]
        for advisory_id in [a for a in held if a not in holding]:
            self._close(deployment.deployment_id, advisory_id, moment)
        for advisory_id in sorted(holding - held.keys()):
            self._open(deployment.deployment_id, self.advisories[advisory_id], moment)

    def _rebuild(self, deployment: Deployment) -> None:
        """Work out every exposure of the deployment again from its scans (D-82)."""
        deployment_id = deployment.deployment_id
        open_now = self.exposures[deployment_id] = {}
        versions_of = timelines(deployment.scans)
        for advisory_id in self.advisories_about(deployment.ever):
            advisory = self.advisories[advisory_id]
            found = runs(deployment_id, versions_of[advisory.key], advisory)
            key = (deployment_id, advisory_id)
            if found:
                self.instances[key] = found
                if found[-1].closed is None:
                    open_now[advisory_id] = found[-1]
            else:
                self.instances.pop(key, None)

    def advisories_about(self, packages) -> list[str]:
        return sorted(a for p in packages for a in self.advisories_of.get(p, ()))


class View:
    """Day `day` as known now or (D-88) as known at the end of day `known`: the exposures that
    held at its end, their records and the summary."""

    def __init__(self, state: State, day: int, known: int | None = None):
        self.state, self.day = state, day
        self.known = None if known is None or known >= state.highest_day else known
        self.cutoff = None if self.known is None else state.cutoff(self.known)
        self.touched: set[str] = set()      # deployments late scans after the cutoff change
        if self.cutoff is not None:
            for _, scan_day, deployment_id in state.late[
                    bisect.bisect_left(state.late, (self.cutoff,)):]:
                if scan_day <= day:
                    self.touched.add(deployment_id)

    def held(self) -> Held:
        if not self.touched:
            return self.state.held(self.day)
        return self.state.known(("held", self.day, self.known), self._held)

    def _held(self) -> Held:
        state = self.state
        base = state.held(self.day)
        rows = [e for e in base.rows if e.deployment_id not in self.touched]
        for deployment_id in sorted(self.touched):
            versions_of = timelines([s for s in state.deployments[deployment_id].scans
                                     if s.seq < self.cutoff and s.day <= self.day])
            for advisory_id in state.advisories_about(versions_of):
                advisory = state.advisories[advisory_id]
                rows.extend(e for e in runs(deployment_id, versions_of[advisory.key], advisory)
                            if e.holds_on(self.day))
        rows.sort(key=lambda e: e.key)
        return Held(rows)

    def scan(self, deployment_id: str) -> Scan:
        cutoff = self.cutoff if deployment_id in self.touched else None
        return self.state.deployments[deployment_id].scan_at(self.day, cutoff)

    def record(self, e: Exposure) -> dict:
        advisory = self.state.advisories[e.advisory_id]
        scan = self.scan(e.deployment_id)
        fix_by = self.state.due(e, self.day)
        accepted = self.state.accepted_until(e.key, self.day)
        return {"deployment_id": e.deployment_id, "advisory_id": e.advisory_id,
                "ecosystem": e.package[0], "package": e.package[1],
                "version": scan.packages[e.package],
                "via": list(scan.via.get(e.package, ())),
                "opened_day": e.opened_day, "fix_by": fix_by,
                "exploited": advisory.exploited_on(self.day, self.known),
                "overdue": self.day > fix_by and accepted is None,
                "accepted_until": accepted}

    def weight(self, e: Exposure) -> int:
        """The exposure's weight on the day (spec §11, D-83, D-91)."""
        state = self.state
        if state.accepted_until(e.key, self.day) is not None:
            return 0
        advisory = state.advisories[e.advisory_id]
        criticality = state.deployments[e.deployment_id].setting_at(self.day).criticality
        exploited = advisory.exploited_on(self.day, self.known)
        return (criticality * advisory.severity_on(self.day)
                * (rules.EXPLOITED_FACTOR if exploited else 1)
                * (rules.OVERDUE_FACTOR if self.day > state.due(e, self.day) else 1))

    def summary(self) -> dict:
        """The summary of the day; worked out once per day when read as known now."""
        if self.known is not None:
            return self.state.known(("summary", self.day, self.known), self._summary)
        return self.state.summary(self.day, self._summary)

    def _summary(self) -> dict:
        state, day = self.state, self.day
        opened, overdue, exploited, risk = 0, 0, 0, 0
        for e in self.held().rows:
            advisory = state.advisories[e.advisory_id]
            opened += 1
            overdue += day > state.due(e, day) and state.accepted_until(e.key, day) is None
            exploited += advisory.exploited_on(day, self.known)
            risk += self.weight(e)
        return {"day": day, "open_exposures": opened, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
