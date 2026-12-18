"""The service's state and the mutations that change it.

Every mutation is an *operation*: a plain JSON object (`op`) that `State.apply` carries out
deterministically. A request is validated elsewhere, turned into an operation, applied, and the
operation is written to the log; restarting and importing replay the same operations. Nothing
here reads a clock or a random source.

A package is its ecosystem and its name together (`Package`). Versions are kept as the request
that gave them wrote them, and compared by their key in the package's ecosystem (`versions`).

What the service was told is kept on a timeline of moments (`timeline`, D-81..D-87). Every
pair (deployment, advisory) keeps its exposures (`instances`); those holding at the latest
moment are the open ones (`exposures`). A request at the latest moment changes them in place; a
late scan works out the deployment's exposures again from its scans, so opened days may move
and exposures may split, appear or vanish ("as known now").

Every day is kept as known now (`reading.Day`): the day before the highest as it ended, patched
by late scans and earlier exploit flags, and the highest day as requests change it. Reads go
through `reading.View`.
"""
from __future__ import annotations

import bisect
from collections import OrderedDict
from dataclasses import dataclass

from . import graph, rules, versions
from .reading import Day, View
from .timeline import (Advisory, Deployment, Exposure, Moment, Package, Scan,  # noqa: F401  pylint: disable=unused-import
                       runs, timelines)

FEED, SCANNER, OPS = "feed", "scanner", "ops"
LATE = 14                          # how many days below the highest a scan may be dated (D-84)
KEPT_KNOWN = 64                    # `known` reads kept worked out (they never change)
KEPT_PAST = 100_000                # past exposures of one deployment, advisories covering a version


def team_caller(team_id: str) -> str:
    return f"team:{team_id}"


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
        self.pairs_of: dict[str, set[str]] = {d: set() for d in self.deployments}
        self.pairs_with: dict[str, set[str]] = {}        # advisory -> deployments with a pair
        self.flagged: set[str] = set()                   # advisories with an exploit flag
        self.days: dict[int, Day] = {}                   # every day before the highest kept
        self.day_keys: list[int] = []
        self._today = Day(0, {})
        self._stale: set[str] = set()                    # deployments to work out again today
        self._known: OrderedDict[tuple, object] = OrderedDict()
        self.past: dict[tuple, object] = {}              # worked out about days before the highest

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
        found = self.acceptances.get(key)
        if not found:
            return None
        return max((until for start, until in found if start <= day <= until), default=None)

    def due(self, e: Exposure, day: int) -> int:
        """The exposure's fix-by day read on `day` (D-83)."""
        return rules.fix_by(e.opened_day, self.advisories[e.advisory_id].severity_on(day))

    def day(self, day: int) -> Day:
        """Day `day` as known now. A day before the highest on which nothing was dated ended
        as the last day before it with a request did."""
        if day >= self.highest_day:
            today = self._today
            for deployment_id in self._stale:
                today.put(deployment_id, self._sorted(self.exposures[deployment_id].values()))
            self._stale.clear()
            return today
        found = self.days.get(day)
        if found is None:
            before = self.days[self.day_keys[bisect.bisect_right(self.day_keys, day) - 1]]
            found = self._keep(Day(day, dict(before.rows)))
        return found

    def _keep(self, day: Day) -> Day:
        self.days[day.day] = day
        bisect.insort(self.day_keys, day.day)
        return day

    @staticmethod
    def _sorted(exposures) -> list[Exposure]:
        return sorted(exposures, key=lambda e: e.advisory_id)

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

    def kept_past(self, what: tuple, work_out):
        """Something about a day before the highest that no request can change any more (it
        names the scans it reads), worked out once; the latest `KEPT_PAST` of them are kept."""
        found = self.past.get(what)
        if found is None:
            found = self.past[what] = work_out()
            if len(self.past) > KEPT_PAST:
                del self.past[next(iter(self.past))]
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
        if op["day"] > self.highest_day:
            self._end_day(op["day"])
        getattr(self, f"_op_{op['kind']}")(op, seq)
        self.seq += 1
        self.top_days.append(self.highest_day)

    def _end_day(self, day: int) -> None:
        """The highest day ends: keep it, with every part of its summary worked out, and
        start `day` from it."""
        ended = self.day(self.highest_day)
        ended.complete(self)
        self._keep(ended)
        self._today = Day(day, dict(ended.rows))
        self.highest_day = day

    def _touch(self, deployment_id: str) -> None:
        """Today's exposures or weights of the deployment changed."""
        self._stale.add(deployment_id)

    def _patch(self, deployment_id: str, day: int) -> None:
        """A late scan dated `day` changed the deployment's exposures: work out its
        exposures again on every kept day from `day` on."""
        self.day(day)                                # keep `day` itself, as it was
        pairs = [self.instances[(deployment_id, a)] for a in sorted(self.pairs_of[deployment_id])]
        for kept in self.day_keys[bisect.bisect_left(self.day_keys, day):]:
            self.days[kept].put(deployment_id, [e for found in pairs for e in found
                                                if e.holds_on(kept)])
        self._touch(deployment_id)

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
        for deployment_id in self.pairs_with.get(advisory.advisory_id, ()):  # weights
            self._touch(deployment_id)

    def _op_withdrawal(self, op: dict, seq: int) -> None:
        advisory = self.advisories[op["advisory_id"]]
        advisory.withdrawn = (op["day"], seq)
        self._settle(advisory, advisory.withdrawn)

    def _op_exploited(self, op: dict, _seq: int) -> None:
        advisory = self.advisories[op["advisory_id"]]
        advisory.exploited_day = op.get("since", op["day"])
        advisory.flag_day = op["day"]
        self.flagged.add(advisory.advisory_id)
        exposed = self.pairs_with.get(advisory.advisory_id, set())
        for kept in self.day_keys[bisect.bisect_left(self.day_keys, advisory.exploited_day):]:
            parts = self.days[kept].parts
            for deployment_id in exposed:
                parts.pop(deployment_id, None)       # worked out again when read
        for deployment_id in exposed:
            self._touch(deployment_id)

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
            self._patch(deployment.deployment_id, op["day"])

    def _op_change(self, op: dict, _seq: int) -> None:
        self.deployments[op["deployment_id"]].change(op["day"], op.get("criticality"),
                                                     op.get("windows"))
        self._touch(op["deployment_id"])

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
        self._touch(op["deployment_id"])

    def _op_plan(self, op: dict, _seq: int) -> None:
        self.plans[op["day"]] = {"day": op["day"], "slots": op["slots"],
                                 "upgrades": [dict(u) for u in op["upgrades"]]}

    # ---- exposures -------------------------------------------------------------------------

    def _open(self, deployment_id: str, advisory: Advisory, moment: Moment) -> None:
        exposure = Exposure(deployment_id, advisory.advisory_id, advisory.key, moment)
        self.exposures[deployment_id][advisory.advisory_id] = exposure
        self.instances.setdefault(exposure.key, []).append(exposure)
        self.pairs_of[deployment_id].add(advisory.advisory_id)
        self.pairs_with.setdefault(advisory.advisory_id, set()).add(deployment_id)
        self._touch(deployment_id)

    def _close(self, deployment_id: str, advisory_id: str, moment: Moment) -> None:
        self.exposures[deployment_id].pop(advisory_id).closed = moment
        self._touch(deployment_id)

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
                self.pairs_of[deployment_id].add(advisory_id)
                self.pairs_with.setdefault(advisory_id, set()).add(deployment_id)
                if found[-1].closed is None:
                    open_now[advisory_id] = found[-1]
            else:
                self.instances.pop(key, None)
                self.pairs_of[deployment_id].discard(advisory_id)
                self.pairs_with.get(advisory_id, set()).discard(deployment_id)

    def advisories_about(self, packages) -> list[str]:
        return sorted(a for p in packages for a in self.advisories_of.get(p, ()))


