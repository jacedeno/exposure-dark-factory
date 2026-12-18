"""The operations dashboard (spec stage 2, "Dashboard"; D-41..D-46): one self-contained page,
read from disk once and served as it is. Its script reads the fleet through the API."""
from __future__ import annotations

import pathlib


class Page(str):
    """Text answered as an HTML page rather than JSON."""

    content_type = "text/html; charset=utf-8"


PAGE = Page((pathlib.Path(__file__).parent / "dashboard.html").read_text(encoding="utf-8"))
