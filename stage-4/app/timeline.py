"""The timeline of what the service was told (stage 4, "Exposures over time", "Late scans";
D-81..D-87).

Every applied operation has a *moment*: its `day` and its sequence number (the order it was
accepted in). Only scans may be accepted with a `day` below the highest accepted day (D-84), so
only scans are put into the past. A deployment keeps every scan in moment order and runs, at a
moment, what the last one up to it reported; an advisory keeps its publication and every
amendment (`Revision`) and its withdrawal. An *exposure* is one maximal run of moments in which
a deployment runs the advisory's package at a version its ranges hold (`Exposure`, `runs`).
Nothing here reads a clock or a random source.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
from operator import itemgetter

from . import rules, versions

END = 1 << 62                      # a sequence number after every request: (day, END) ends day

Package = tuple[str, str]          # (ecosystem, name)
Moment = tuple[int, int]           # (day, sequence number)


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

    def covers_on(self, day: int, version: rules.Version) -> bool:
        """Whether, at the end of `day`, the advisory exposes `version`."""
        at = bisect.bisect_right(self.revision_days, day) - 1
        return at >= 0 and (self.withdrawn is None or self.withdrawn[0] > day) and \
            rules.inside(version, self.revisions[at].parsed)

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


def timelines(scans: list[Scan], packages=None) -> dict[Package, Timeline]:
    """For every package the scans (in moment order) report, or only `packages`, the moments
    at which the version the deployment runs of it changes, and the version from then on
    (None: not at all)."""
    found: dict[Package, Timeline] = {}
    for package in packages if packages is not None else {p for s in scans for p in s.keys}:
        changes, last = [], None
        for scan in scans:
            version = scan.keys.get(package)
            if version != last:
                changes.append((scan.moment, version))
                last = version
        found[package] = changes
    return found


_moment = itemgetter(0)


def runs(deployment_id: str, timeline: Timeline, advisory: Advisory) -> list[Exposure]:
    """The exposures to `advisory` of a deployment whose versions of the advisory's package
    change as `timeline` says, oldest first: rule 2 is worked out after every moment at which
    either changes."""
    package, found = advisory.key, []
    version, revision, holding = None, None, False
    merged = [(moment, (v,)) for moment, v in timeline]
    merged += advisory.events()
    merged.sort(key=_moment)           # stable: a version change first on a shared moment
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
