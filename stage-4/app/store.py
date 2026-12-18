"""Durable state: an append-only log, fsync'd before any answer is sent (D-13).

The log's first line is the base (the reset body), the oldest day `as_of` may name and the oldest
day a scan or `known` may name (D-89); every
later line is one completed request:
the caller, its idempotency key, path, canonical body, status, response, and the operation it
applied (or null for a refusal). Replaying the lines rebuilds the state exactly. A line torn by
a hard kill was never answered, so it is dropped on load.
"""
from __future__ import annotations

import json
import os
import pathlib

LOG_NAME = "state.log"


def dumps(value) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class Log:
    """The log file in `directory`."""

    def __init__(self, directory: str | os.PathLike):
        self.directory = pathlib.Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.path = self.directory / LOG_NAME
        self._file = None

    def load(self) -> tuple[dict | None, int, int, list[dict]]:
        """The base, both floors and the records on disk; (None, 0, 0, []) when nothing was
        ever reset."""
        if not self.path.exists():
            return None, 0, 0, []
        data = self.path.read_bytes()
        lines, good = [], 0
        for raw in data.split(b"\n")[:-1]:
            try:
                lines.append(json.loads(raw))
            except ValueError:
                break
            good += len(raw) + 1
        if good < len(data):           # a torn tail: never answered, so never happened
            with open(self.path, "r+b") as file:
                file.truncate(good)
                file.flush()
                os.fsync(file.fileno())
        if not lines:
            return None, 0, 0, []
        return lines[0]["base"], lines[0]["floor"], lines[0]["known_floor"], lines[1:]

    def append(self, record: dict) -> None:
        if self._file is None:
            self._file = open(self.path, "ab")  # pylint: disable=consider-using-with
        self._file.write((dumps(record) + "\n").encode())
        self._file.flush()
        os.fsync(self._file.fileno())

    def close(self) -> None:
        if self._file is not None:
            self._file.close()
            self._file = None

    def replace(self, base: dict, records: list[dict], floor: int = 0,
                known_floor: int = 0) -> None:
        """Atomically make the log hold `base`, both floors and `records` only."""
        self.close()
        temporary = self.directory / (LOG_NAME + ".new")
        with open(temporary, "wb") as file:
            header = {"base": base, "floor": floor, "known_floor": known_floor}
            file.write((dumps(header) + "\n").encode())
            for record in records:
                file.write((dumps(record) + "\n").encode())
            file.flush()
            os.fsync(file.fileno())
        os.replace(temporary, self.path)
        directory = os.open(self.directory, os.O_RDONLY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
