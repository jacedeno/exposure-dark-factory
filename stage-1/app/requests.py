"""Validation of request bodies (spec §3-§10, D-1, D-5, D-10, D-12, D-15).

Each `*_body` function checks a parsed JSON body and returns it unchanged, or raises a 422
`ApiError`. None of them look at the state.
"""
from __future__ import annotations

from . import rules
from .errors import criticality, fields, integer, invalid, windows

MOST_RANGES = 10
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


def _version(value, name: str = "version") -> rules.Version:
    parsed = rules.parse_version(value)
    if parsed is None:
        raise invalid(f"{name} must be a version MAJOR.MINOR.PATCH")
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


def release_body(body) -> dict:
    fields(body, {"package", "version", "day"})
    _package(body["package"])
    _version(body["version"])
    integer(body, "day", 0)
    return body


def advisory_body(body) -> dict:
    fields(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
    _id(body["advisory_id"], "advisory_id")
    _package(body["package"])
    ranges = body["ranges"]
    if not isinstance(ranges, list) or not 1 <= len(ranges) <= MOST_RANGES:
        raise invalid("ranges must hold 1 to 10 ranges")
    for one in ranges:
        fields(one, {"introduced", "fixed"}, what="a range")
        introduced = None if one["introduced"] is None else _version(one["introduced"],
                                                                     "introduced")
        fixed = None if one["fixed"] is None else _version(one["fixed"], "fixed")
        if introduced is not None and fixed is not None and not introduced < fixed:
            raise invalid("a range's introduced must be older than its fixed")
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
        fields(one, {"package", "version"}, what="a package")
        _package(one["package"])
        _version(one["version"])
        if one["package"] in seen:
            raise invalid(f"package {one['package']} is listed twice")
        seen.add(one["package"])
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
