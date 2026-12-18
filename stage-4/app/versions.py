"""Versions of the four ecosystems (spec stage 2, "Versions"): what text is a version, and the
key it sorts by.

`key(ecosystem, text)` returns a tuple, or None when `text` is not a version of `ecosystem`.
Two versions of one ecosystem compare as their keys compare, and are *the same version*
exactly when their keys are equal, however they are written. Keys of different ecosystems are
never compared. Pure functions, no state.
"""
from __future__ import annotations

import functools
import re

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
PLAIN = "plain"
LONGEST = 64                                  # characters of a version, in every ecosystem

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"            # a number: no leading zero, at most 9 digits

_PLAIN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})")
_IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_WREN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})"
                   rf"(?:-({_IDENTIFIERS}))?(?:\+{_IDENTIFIERS})?")
_HERON = re.compile(rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
                    rf"(?:(a|b|rc)({_NUMBER})|\.(post|dev)({_NUMBER}))?")
_CRANE = re.compile(rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_DIGIT_RUN = re.compile(r"[0-9]+")
_CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_MOST_DIGITS = 9                               # a crane digit run, leading zeros allowed

# heron suffix ranks: .dev < a < b < rc < no suffix < .post
_HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
# crane characters: `~` < end of a run (0) < letters (their code point) < `.` < `+`
_CRANE_CHAR = {"~": -1, ".": 1000, "+": 1001}
_CRANE_END = 0
_CRANE_EMPTY_RUN = ((_CRANE_END,), 0)          # an empty non-digit run and an empty digit run


def _plain(text: str):
    found = _PLAIN.fullmatch(text)
    return None if found is None else tuple(int(n) for n in found.groups())


def _wren(text: str):
    found = _WREN.fullmatch(text)
    if found is None:
        return None
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()                     # no pre-release: newer than any pre-release
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():               # numeric: must be a number
            if re.fullmatch(_NUMBER, identifier) is None:
                return None
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron(text: str):
    found = _HERON.fullmatch(text)
    if found is None:
        return None
    epoch, release, pre, pre_number, other, other_number = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:        # the shorter release is followed by zeros
        numbers.pop()
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), _HERON_RANK[kind], int(number or 0)


def _crane_part(text: str) -> tuple:
    """A crane upstream part or revision as alternating (non-digit run, digit run) pairs; the
    final pair stands for every empty run after the end. Only the first pair can have an
    empty non-digit run, so two texts make equal tuples exactly when they are the same."""
    runs = [(tuple(_CRANE_CHAR.get(c, ord(c)) for c in letters) + (_CRANE_END,),
             int(digits or 0))
            for letters, digits in _CRANE_RUNS.findall(text) if letters or digits]
    return (*runs, _CRANE_EMPTY_RUN)


def _crane(text: str):
    found = _CRANE.fullmatch(text)
    if found is None or any(len(run) > _MOST_DIGITS for run in _DIGIT_RUN.findall(text)):
        return None
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


_KEYS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


def key(ecosystem: str, text) -> tuple | None:
    """What a version of `ecosystem` sorts by, or None when `text` is not one of its versions
    (including text over 64 characters)."""
    if not isinstance(text, str) or len(text) > LONGEST or not text.isascii():
        return None
    return _cached_key(ecosystem, text)


@functools.lru_cache(maxsize=1 << 16)
def _cached_key(ecosystem: str, text: str) -> tuple | None:
    return _KEYS[ecosystem](text)


def is_ecosystem(value) -> bool:
    return isinstance(value, str) and value in _KEYS
