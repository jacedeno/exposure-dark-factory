"""Unit tests of the dashboard page (spec stage 2, "Dashboard"; D-41..D-46)."""
from __future__ import annotations

import re
import unittest

from .base import Harness

TESTIDS = ("dashboard-token", "dashboard-open", "dashboard-refresh", "dashboard-error",
           "exposures-ecosystem")


class DashboardTest(Harness):
    def test_served_without_a_token(self):
        status, text = self.service.handle("GET", "/dashboard", {}, b"")
        self.assertEqual(status, 200)
        self.assertEqual(text.content_type, "text/html; charset=utf-8")
        for testid in TESTIDS:
            self.assertIn(f'data-testid="{testid}"', text)
        self.assertEqual(re.findall(r'<option value="([a-z]*)"', text),
                         ["", "plain", "wren", "heron", "crane"])
        self.assertEqual(self.code("POST", "/dashboard", "ops", {}),
                         (405, "method_not_allowed"))

    def test_loads_nothing_from_another_host(self):
        text = self.service.handle("GET", "/dashboard", {}, b"")[1]
        self.assertNotRegex(text, r"(?i)(https?:)?//[a-z0-9]")
        self.assertNotRegex(text, r"(?i)<(link|img|iframe)|src=|@import|url\(")
        self.assertNotIn("innerHTML", text)

    def test_fleet_elements_are_built_only_after_a_read(self):
        text = self.service.handle("GET", "/dashboard", {}, b"")[1]
        markup = text.split("<script>")[0]
        self.assertNotIn('data-testid="summary-', markup)
        self.assertNotIn('data-testid="exposure', markup.replace("exposures-ecosystem", ""))


if __name__ == "__main__":
    unittest.main()
