"""The error answer of spec §4 and the helpers that validate request bodies."""
from __future__ import annotations


class ApiError(Exception):
    """A refusal: answered as {"error": {"code", "message"}} with `status`."""

    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message

    def body(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def invalid(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def not_found(message: str) -> ApiError:
    return ApiError(404, "not_found", message)


def conflict(code: str, message: str) -> ApiError:
    return ApiError(409, code, message)


def is_int(value) -> bool:
    """A JSON integer: not a boolean, not a float (D-5)."""
    return type(value) is int  # pylint: disable=unidiomatic-typecheck


def fields(body, required: set[str], optional: set[str] = frozenset(), what: str = "body") -> dict:
    """`body` as an object with every `required` field and nothing beyond `optional`."""
    if not isinstance(body, dict):
        raise invalid(f"{what} must be an object")
    missing = required - body.keys()
    if missing:
        raise invalid(f"{what} is missing {', '.join(sorted(missing))}")
    unknown = body.keys() - required - optional
    if unknown:
        raise invalid(f"{what} has unknown field {', '.join(sorted(unknown))}")
    return body


def integer(body: dict, name: str, low: int, high: int | None = None) -> int:
    """An integer field within [low, high]."""
    value = body[name]
    if not is_int(value) or value < low or (high is not None and value > high):
        bound = f"{low}..{high}" if high is not None else f"{low} or more"
        raise invalid(f"{name} must be an integer {bound}")
    return value


def windows(value) -> list[int]:
    """A non-empty list of distinct integers 0..6 (spec §4)."""
    if not isinstance(value, list) or not value or \
            not all(is_int(w) and 0 <= w <= 6 for w in value) or len(set(value)) != len(value):
        raise invalid("windows must be a non-empty list of distinct integers 0..6")
    return list(value)


def criticality(value) -> int:
    if not is_int(value) or not 1 <= value <= 5:
        raise invalid("criticality must be an integer 1..5")
    return value
