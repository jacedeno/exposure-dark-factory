"""The arithmetic of the specification: ranges, names, ids, fix-by days and weights (spec §3,
§9, §11). Versions and their order are in `versions`. Pure functions, no state."""
from __future__ import annotations

import re

PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5
FIX_BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))  # severity floor -> days to fix

Version = tuple          # a version's key in its ecosystem (versions.key)
Range = tuple["Version | None", "Version | None"]   # (introduced, fixed)


def is_package(text) -> bool:
    return isinstance(text, str) and PACKAGE_RE.fullmatch(text) is not None


def is_id(text) -> bool:
    return isinstance(text, str) and ID_RE.fullmatch(text) is not None


def inside(v: Version, ranges: list[Range]) -> bool:
    """Whether version `v` lies inside any of `ranges` (spec §3), all keys of one ecosystem."""
    return any((introduced is None or v >= introduced) and (fixed is None or v < fixed)
               for introduced, fixed in ranges)


def days_to_fix(severity: int) -> int:
    """How many days after it opens an exposure of `severity` is due (spec §9)."""
    for floor, days in FIX_BANDS:
        if severity >= floor:
            return days
    raise ValueError(f"severity {severity} is below every band")


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (spec §9)."""
    return opened_day + days_to_fix(severity)


def weight(criticality: int, severity: int, exploited_day: int | None, day: int,
           due: int) -> int:
    """An open exposure's weight on `day` (spec §11)."""
    exploited = exploited_day is not None and exploited_day <= day
    return (criticality * severity * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if day > due else 1))
