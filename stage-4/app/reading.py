"""Reading a day: the exposures that held at its end, their records and the summary (spec §9,
§11; stage 3, "Reading the past"; stage 4, "Exposures over time", "Reading what was known";
D-82, D-83, D-88, D-91, D-96).

A `Day` keeps, for one day as known now, every deployment's exposures holding at its end and,
once worked out, each deployment's part of the summary. A day before the highest changes only
through a late scan (one deployment's exposures, on the scan's day and later) or an exploit flag
whose `since` is earlier (the parts of the deployments exposed to that advisory), so the days are
kept and those deployments are worked out again; the highest day is kept up to date as requests
change it (`State.day`). A read is then a concatenation and a sum over deployments, quick
however many reads are in flight (D-96).

`View` reads one day as known now or, with `known`, as known at the end of a later day: it
leaves out every request accepted from the first one with a `day` after `known` on. Of those,
only late scans and exploit flags can say anything about a day up to `known`, so the view works
out again the deployments such scans touch and counts flags accepted after `known` as unsent.
A day before the highest never changes but through late scans, so a deployment's exposures
worked out from one set of its scans, and the advisories covering a version, are kept
(`State.kept_past`) for the next view that needs them.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import rules
from .timeline import Exposure, Scan, runs, timelines

if TYPE_CHECKING:
    from .state import State

Part = tuple[int, int, int, int]       # open, overdue, exploited open, risk
NOTHING: Part = (0, 0, 0, 0)


@dataclass
class Held:
    """The exposures holding at the end of a day, in list order (spec §9), and their keys."""
    rows: list[Exposure]
    keys: list[tuple[str, str]]

    @classmethod
    def of(cls, rows: dict[str, list[Exposure]]) -> Held:
        found = [e for d in sorted(rows) for e in rows[d]]
        return cls(found, [e.key for e in found])

    def spliced(self, rows: dict[str, list[Exposure]], changed) -> Held:
        """These exposures with those of the `changed` deployments replaced by theirs in
        `rows` (advisory ids sort below "\x7f")."""
        found, keys, at = [], [], 0
        for deployment_id in sorted(changed):
            start = bisect.bisect_left(self.keys, (deployment_id,), at)
            found += self.rows[at:start]
            keys += self.keys[at:start]
            mine = rows.get(deployment_id, ())
            found += mine
            keys += [e.key for e in mine]
            at = bisect.bisect_left(self.keys, (deployment_id, "\x7f"), start)
        found += self.rows[at:]
        keys += self.keys[at:]
        return Held(found, keys)


class Day:
    """One day as known now: each deployment's exposures holding at its end, by advisory id,
    and each deployment's part of the summary once worked out."""

    def __init__(self, day: int, rows: dict[str, list[Exposure]]):
        self.day = day
        self.rows = rows                  # deployment -> its exposures (non-empty lists only)
        self.parts: dict[str, Part] = {}
        self._held: Held | None = None
        self._changed: set[str] = set()   # deployments put since `_held` was made

    def put(self, deployment_id: str, rows: list[Exposure]) -> None:
        """A deployment's exposures changed: the lists are replaced, never changed in place,
        since days share them."""
        if rows:
            self.rows[deployment_id] = rows
        else:
            self.rows.pop(deployment_id, None)
        self.parts.pop(deployment_id, None)
        self._changed.add(deployment_id)

    def held(self) -> Held:
        if self._held is None:
            self._held = Held.of(self.rows)
        elif self._changed:
            self._held = self._held.spliced(self.rows, self._changed)
        self._changed = set()
        return self._held

    def complete(self, state: State) -> None:
        """Work out every deployment's part not worked out yet."""
        facts: dict = {}
        for deployment_id, rows in self.rows.items():
            if deployment_id not in self.parts:
                self.parts[deployment_id] = part(state, rows, self.day, None, facts)

    def summary(self, state: State) -> dict:
        self.complete(state)
        return summed(self.day, self.parts.values())


def part(state: State, rows: list[Exposure], day: int, known: int | None = None,  # pylint: disable=too-many-arguments,too-many-positional-arguments
         facts: dict | None = None) -> Part:
    """One deployment's part of the summary of `day` (D-83, D-91): its exposures `rows`.
    `facts` keeps each advisory's severity, days to fix and exploited flag on `day` (as
    known at the end of `known`) for the next deployment's part."""
    if not rows:
        return NOTHING
    if facts is None:
        facts = {}
    criticality = state.deployments[rows[0].deployment_id].setting_at(day).criticality
    overdue = exploited = risk = 0
    for e in rows:
        fact = facts.get(e.advisory_id)
        if fact is None:
            advisory = state.advisories[e.advisory_id]
            severity = advisory.severity_on(day)
            fact = facts[e.advisory_id] = (severity, rules.days_to_fix(severity),
                                           advisory.exploited_on(day, known))
        severity, days, hit = fact
        late = day > e.opened[0] + days
        exploited += hit
        if state.accepted_until((e.deployment_id, e.advisory_id), day) is None:
            overdue += late
            risk += criticality * severity * (rules.EXPLOITED_FACTOR if hit else 1) * \
                (rules.OVERDUE_FACTOR if late else 1)
    return len(rows), overdue, exploited, risk


def summed(day: int, parts) -> dict:
    opened = overdue = exploited = risk = 0
    for one in parts:
        opened += one[0]
        overdue += one[1]
        exploited += one[2]
        risk += one[3]
    return {"day": day, "open_exposures": opened, "overdue": overdue,
            "exploited_open": exploited, "risk": risk}


def past_rows(state: State, deployment_id: str, day: int, cutoff: int) -> list[Exposure]:
    """The deployment's exposures holding at the end of `day`, a day before the highest, as its
    scans accepted before request `cutoff` say. Such a day changes only through late scans,
    each with its own sequence number, so the answer for one set of scans never changes."""
    scans = [s for s in state.deployments[deployment_id].scans
             if s.seq < cutoff and s.day <= day]
    newest = max((s.seq for s in scans), default=-1)    # names the set: every seq below cutoff
    return state.kept_past(("rows", deployment_id, day, newest),
                           lambda: _past_rows(state, deployment_id, day, scans))


def _past_rows(state: State, deployment_id: str, day: int, scans: list[Scan]):
    holding = [a for p, v in (scans[-1].keys.items() if scans else ())
               for a in covering(state, day, p, v)]
    versions_of = timelines(scans, {state.advisories[a].key for a in holding})
    rows = []
    for advisory_id in sorted(holding):          # when each began: walk the scans
        advisory = state.advisories[advisory_id]
        rows.extend(e for e in runs(deployment_id, versions_of[advisory.key], advisory)
                    if e.holds_on(day))
    return rows


def covering(state: State, day: int, package, version) -> tuple[str, ...]:
    """The advisories exposing `version` of `package` at the end of `day`, a day before the
    highest (advisories, amendments and withdrawals are never dated before the highest day)."""
    return state.kept_past(("covering", day, package, version), lambda: tuple(
        a for a in state.advisories_of.get(package, ())
        if state.advisories[a].covers_on(day, version)))


class View:
    """Day `day` as known now or (D-88) as known at the end of day `known`."""

    def __init__(self, state: State, day: int, known: int | None = None):
        self.state, self.day = state, day
        self.base = state.day(day)
        self.known = None if known is None or known >= state.highest_day else known
        self.cutoff = None if self.known is None else state.cutoff(self.known)
        self.touched: set[str] = set()      # deployments late scans after the cutoff change
        self.unsent: set[str] = set()       # advisories whose flag came after `known`
        self._scans: dict[str, Scan] = {}
        self._facts: dict[str, tuple[int, bool]] = {}   # advisory -> (days to fix, exploited)
        if self.known is not None:
            for _, scan_day, deployment_id in state.late[
                    bisect.bisect_left(state.late, (self.cutoff,)):]:
                if scan_day <= day:
                    self.touched.add(deployment_id)
            self.unsent = {a for a in state.flagged if state.advisories[a].flag_day > self.known
                           and state.advisories[a].exploited_day <= day}

    # ---- the exposures -----------------------------------------------------------------

    def rows(self) -> dict[str, list[Exposure]]:
        """Each deployment's exposures holding at the end of the day, as the view knows it."""
        if not self.touched:
            return self.base.rows
        return self.state.known(("rows", self.day, self.known), self._rows)

    def _rows(self) -> dict[str, list[Exposure]]:
        found = dict(self.base.rows)
        for deployment_id in self.touched:
            rows = past_rows(self.state, deployment_id, self.day, self.cutoff)
            if rows:
                found[deployment_id] = rows
            else:
                found.pop(deployment_id, None)
        return found

    def held(self) -> Held:
        if not self.touched:
            return self.base.held()
        return self.state.known(("held", self.day, self.known),
                                lambda: self.base.held().spliced(self.rows(), self.touched))

    def scan(self, deployment_id: str) -> Scan:
        if deployment_id not in self._scans:
            cutoff = self.cutoff if deployment_id in self.touched else None
            self._scans[deployment_id] = self.state.deployments[deployment_id].scan_at(
                self.day, cutoff)
        return self._scans[deployment_id]

    def record(self, e: Exposure) -> dict:
        """The exposure as `GET /exposures` lists it on the view's day."""
        facts = self._facts.get(e.advisory_id)
        if facts is None:
            advisory = self.state.advisories[e.advisory_id]
            facts = self._facts[e.advisory_id] = (
                rules.days_to_fix(advisory.severity_on(self.day)),
                advisory.exploited_on(self.day, self.known))
        days, exploited = facts
        scan = self._scans.get(e.deployment_id) or self.scan(e.deployment_id)
        fix_by = e.opened[0] + days
        accepted = self.state.accepted_until((e.deployment_id, e.advisory_id), self.day)
        return {"deployment_id": e.deployment_id, "advisory_id": e.advisory_id,
                "ecosystem": e.package[0], "package": e.package[1],
                "version": scan.packages[e.package],
                "via": list(scan.via.get(e.package, ())),
                "opened_day": e.opened[0], "fix_by": fix_by, "exploited": exploited,
                "overdue": self.day > fix_by and accepted is None,
                "accepted_until": accepted}

    # ---- the summary -------------------------------------------------------------------

    def summary(self) -> dict:
        if self.known is None:
            return self.base.summary(self.state)
        return self.state.known(("summary", self.day, self.known), self._summary)

    def _summary(self) -> dict:
        """The day's parts as known now, with the deployments the view sees otherwise (late
        scans after the cutoff, flags sent after `known`) worked out again."""
        state, base = self.state, self.base
        base.complete(state)
        changed = set(self.touched)
        for advisory_id in self.unsent:
            changed.update(d for d in state.pairs_with.get(advisory_id, ())
                           if any(e.advisory_id == advisory_id for e in base.rows.get(d, ())))
        rows = self.rows()
        parts = [p for d, p in base.parts.items() if d not in changed]
        facts: dict = {}
        parts += [part(state, rows.get(d, []), self.day, self.known, facts) for d in changed]
        return summed(self.day, parts)
