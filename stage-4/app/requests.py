"""Validation of request bodies (spec §3-§10, D-1, D-5, D-10, D-12, D-15; stage 2, D-23..D-34;
stage 3, D-50 and D-51; stage 4, D-75, D-76, D-80, D-90).

Each `*_body` function checks a parsed JSON body and returns it unchanged, or raises a 422
`ApiError`. None of them look at the state; an amendment's ranges are checked in the ecosystem
of the advisory it amends, which the caller passes.
"""
from __future__ import annotations

from . import rules, versions
from .errors import criticality, fields, integer, invalid, windows

MOST_RANGES = 10
MOST_REQUIRES = 10
MOST_SLOTS = 1000
MOST_SEVERITY = 100
MOST_LIKELIHOOD = 1000
KEY_LENGTH = (1, 200)


def idempotency_key(value: str | None) -> str:
    if value is None or not KEY_LENGTH[0] <= len(value) <= KEY_LENGTH[1]:
        raise invalid("Idempotency-Key must be 1 to 200 characters")
    return value


def _package(value) -> str:
    if not rules.is_package(value):
        raise invalid("package must match ^[a-z0-9][a-z0-9-]{0,63}$")
    return value


def ecosystem(body: dict) -> str:
    """The optional `ecosystem` of `body` (D-23): absent is plain."""
    if "ecosystem" not in body:
        return versions.PLAIN
    if not versions.is_ecosystem(body["ecosystem"]):
        raise invalid(f"ecosystem must be one of {', '.join(versions.ECOSYSTEMS)}")
    return body["ecosystem"]


def _version(value, in_ecosystem: str, name: str = "version") -> rules.Version:
    parsed = versions.key(in_ecosystem, value)
    if parsed is None:
        raise invalid(f"{name} must be a {in_ecosystem} version of at most "
                      f"{versions.LONGEST} characters")
    return parsed


def _id(value, name: str) -> str:
    if not rules.is_id(value):
        raise invalid(f"{name} must match ^[A-Za-z0-9_.:-]{{1,64}}$")
    return value


def _token(value, name: str = "token") -> str:
    if not isinstance(value, str) or not value:
        raise invalid(f"{name} must be a non-empty string")
    return value


def day_only(body) -> dict:
    fields(body, {"day"})
    integer(body, "day", 0)
    return body


def exploited_body(body) -> dict:
    """D-80: the flag's day and, optionally, the day exploitation began (0..day)."""
    fields(body, {"day"}, {"since"})
    day = integer(body, "day", 0)
    if "since" in body:
        integer(body, "since", 0, day)
    return body


def _ranges(ranges, in_ecosystem: str) -> None:
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= MOST_RANGES:
        raise invalid("ranges must hold 1 to 10 ranges")
    for one in ranges:
        _range(one, in_ecosystem)


def amendment_body(body, in_ecosystem: str) -> dict:
    """D-75: the day and new ranges (in the advisory's ecosystem), a new severity or both."""
    fields(body, {"day"}, {"ranges", "severity"})
    integer(body, "day", 0)
    if "ranges" not in body and "severity" not in body:
        raise invalid("an amendment carries ranges, severity or both")
    if "ranges" in body:
        _ranges(body["ranges"], in_ecosystem)
    if "severity" in body:
        integer(body, "severity", 0, MOST_SEVERITY)
    return body


def acceptance_body(body) -> dict:
    """D-90: a deployment's exposure to an advisory accepted from `day` to `until`."""
    fields(body, {"deployment_id", "advisory_id", "until", "day"})
    _id(body["deployment_id"], "deployment_id")
    _id(body["advisory_id"], "advisory_id")
    day = integer(body, "day", 0)
    integer(body, "until", day)
    return body


def _range(one, in_ecosystem: str) -> None:
    """One range of versions of `in_ecosystem` (spec §3, D-30, D-51)."""
    fields(one, {"introduced", "fixed"}, what="a range")
    introduced = None if one["introduced"] is None else _version(
        one["introduced"], in_ecosystem, "introduced")
    fixed = None if one["fixed"] is None else _version(one["fixed"], in_ecosystem, "fixed")
    if introduced is not None and fixed is not None and not introduced < fixed:
        raise invalid("a range's introduced must be older than its fixed")


def release_body(body) -> dict:
    fields(body, {"package", "version", "day"}, {"ecosystem", "requires"})
    in_ecosystem = ecosystem(body)
    _version(body["version"], in_ecosystem)
    _package(body["package"])
    integer(body, "day", 0)
    if "requires" in body:
        _requires(body["requires"], body["package"], in_ecosystem)
    return body


def _requires(requires, own: str, in_ecosystem: str) -> None:
    """D-50: at most 10 requirements, each another package of the release's ecosystem, at
    most once, with a range of its versions."""
    if not isinstance(requires, list) or len(requires) > MOST_REQUIRES:
        raise invalid("requires must be a list of at most 10 requirements")
    named = set()
    for one in requires:
        fields(one, {"package", "range"}, what="a requirement")
        _package(one["package"])
        if one["package"] == own:
            raise invalid("a release cannot require its own package")
        if one["package"] in named:
            raise invalid(f"package {one['package']} is required twice")
        named.add(one["package"])
        _range(one["range"], in_ecosystem)


def advisory_body(body) -> dict:
    fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
           {"ecosystem"})
    _id(body["advisory_id"], "advisory_id")
    in_ecosystem = ecosystem(body)
    _package(body["package"])
    _ranges(body["ranges"], in_ecosystem)
    integer(body, "severity", 0, MOST_SEVERITY)
    integer(body, "likelihood", 0, MOST_LIKELIHOOD)
    integer(body, "day", 0)
    return body


def scan_body(body) -> dict:
    fields(body, {"day", "packages"})
    integer(body, "day", 0)
    packages = body["packages"]
    if not isinstance(packages, list):
        raise invalid("packages must be a list")
    seen = set()
    for one in packages:
        fields(one, {"package", "version"}, {"ecosystem"}, what="a package")
        in_ecosystem = ecosystem(one)
        _package(one["package"])
        _version(one["version"], in_ecosystem)
        if (in_ecosystem, one["package"]) in seen:
            raise invalid(f"{in_ecosystem} package {one['package']} is listed twice")
        seen.add((in_ecosystem, one["package"]))
    return body


def change_body(body) -> dict:
    fields(body, {"day"}, {"criticality", "windows"})
    integer(body, "day", 0)
    if "criticality" not in body and "windows" not in body:
        raise invalid("a change carries criticality, windows or both")
    if "criticality" in body:
        criticality(body["criticality"])
    if "windows" in body:
        windows(body["windows"])
    return body


def token_body(body) -> dict:
    fields(body, {"token", "day"}, {"role", "team_id"})
    if ("role" in body) == ("team_id" in body):
        raise invalid("name exactly one of role and team_id")
    if "role" in body and body["role"] not in ("feed", "scanner"):
        raise invalid("role must be feed or scanner")
    if "team_id" in body:
        _id(body["team_id"], "team_id")
    _token(body["token"])
    integer(body, "day", 0)
    return body


def yank_body(body) -> dict:
    """D-32: the release to yank."""
    fields(body, {"package", "version", "day"}, {"ecosystem"})
    _version(body["version"], ecosystem(body))
    _package(body["package"])
    integer(body, "day", 0)
    return body


def freeze_body(body) -> dict:
    """D-34: a deployment frozen from `from` to `until`; `from` is at least `day`."""
    fields(body, {"deployment_id", "from", "until", "day"})
    _id(body["deployment_id"], "deployment_id")
    day = integer(body, "day", 0)
    start = integer(body, "from", day)
    integer(body, "until", start)
    return body


def plan_body(body) -> dict:
    fields(body, {"day", "slots"})
    integer(body, "day", 0)
    integer(body, "slots", 0, MOST_SLOTS)
    return body


def reset_body(body) -> dict:
    """The reset document (spec §4, D-10)."""
    fields(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    teams, deployments = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        raise invalid("teams and deployments must be lists")
    tokens = [_token(body[name], name) for name in ("feed_token", "scanner_token", "ops_token")]
    team_ids = set()
    for team in teams:
        fields(team, {"team_id", "token"}, what="a team")
        if _id(team["team_id"], "team_id") in team_ids:
            raise invalid(f"team {team['team_id']} is listed twice")
        team_ids.add(team["team_id"])
        tokens.append(_token(team["token"]))
    if len(set(tokens)) != len(tokens):
        raise invalid("tokens must be unique")
    deployment_ids = set()
    for deployment in deployments:
        fields(deployment, {"deployment_id", "team_id", "criticality", "windows"},
               what="a deployment")
        if _id(deployment["deployment_id"], "deployment_id") in deployment_ids:
            raise invalid(f"deployment {deployment['deployment_id']} is listed twice")
        deployment_ids.add(deployment["deployment_id"])
        if not isinstance(deployment["team_id"], str) or deployment["team_id"] not in team_ids:
            raise invalid(f"deployment {deployment['deployment_id']} names an unlisted team")
        criticality(deployment["criticality"])
        windows(deployment["windows"])
    return body
