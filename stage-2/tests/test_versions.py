"""Unit tests of each ecosystem's version text and order (spec stage 2, "Versions")."""
from __future__ import annotations

import unittest

from app.versions import key


def ascending(test: unittest.TestCase, ecosystem: str, texts: list[str]) -> None:
    """Each version of `texts` is older than the next."""
    keys = [key(ecosystem, t) for t in texts]
    for text, found in zip(texts, keys):
        test.assertIsNotNone(found, text)
    for (older, a), (newer, b) in zip(zip(texts, keys), zip(texts[1:], keys[1:])):
        test.assertLess(a, b, f"{older} < {newer}")


def same(test: unittest.TestCase, ecosystem: str, *texts: str) -> None:
    keys = {key(ecosystem, t) for t in texts}
    test.assertNotIn(None, keys, texts)
    test.assertEqual(len(keys), 1, texts)


def invalid(test: unittest.TestCase, ecosystem: str, *texts) -> None:
    for text in texts:
        test.assertIsNone(key(ecosystem, text), text)


class PlainTest(unittest.TestCase):
    def test_syntax(self):
        invalid(self, "plain", "01.0.0", "1.0", "1.0.0.0", "1.0.0-rc", "1234567890.0.0",
                " 1.0.0", "1.0.0 ", "1.0.0+b", "", None, 1, ["1.0.0"], "١.0.0")
        self.assertEqual(key("plain", "999999999.0.0"), (999999999, 0, 0))

    def test_order(self):
        ascending(self, "plain", ["0.0.0", "1.9.0", "1.10.0", "2.0.0", "2.0.1"])


class WrenTest(unittest.TestCase):
    def test_spec_examples(self):
        for text in ("1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7"):
            self.assertIsNotNone(key("wren", text), text)

    def test_syntax(self):
        invalid(self, "wren", "1.4", "01.4.0", "1.4.0-", "1.4.0+", "1.4.0-rc..1", "1.4.0-rc.",
                "1.4.0-rc.02", "1.4.0-00", "1.4.0-rc_1", "1.4.0+a+b", "1.4.0-é")
        for text in ("1.4.0-0", "1.4.0-0a", "1.4.0-a-b", "1.4.0+001", "1.4.0-x.7.z.92",
                     "1.0.0-" + "a" * 58):
            self.assertIsNotNone(key("wren", text), text)
        self.assertEqual(len("1.0.0-" + "a" * 58), 64)
        invalid(self, "wren", "1.0.0-" + "a" * 59)

    def test_order(self):
        ascending(self, "wren", ["1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1",
                                 "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1",
                                 "1.0.0", "1.0.1-1", "1.0.1", "1.10.0"])
        ascending(self, "wren", ["1.0.0-RC", "1.0.0-rc", "1.0.0-rc.a", "1.0.0-rc.0",
                                 "1.0.0-rc.0.0"])
        ascending(self, "wren", ["1.0.0-alpha", "1.0.0-1"])

    def test_build_metadata_is_ignored(self):
        same(self, "wren", "1.4.0", "1.4.0+exp.7", "1.4.0+001")
        same(self, "wren", "1.4.0-rc.2", "1.4.0-rc.2+exp.7")


class HeronTest(unittest.TestCase):
    def test_spec_examples(self):
        for text in ("2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0"):
            self.assertIsNotNone(key("heron", text), text)

    def test_syntax(self):
        invalid(self, "heron", "2.0rc", "2.0.rc1", "2.0-rc1", "2.0rc1.post1", "1.2.3.4.5.6",
                "01.0", "2.0.dev01", "v2.0", "2.0.post", "2.0post1", "!2.0", "01!2.0",
                "2.0a1b1", "2.0.", "2..0", "2.0 ")
        for text in ("2", "1.2.3.4.5", "0!0", "2.0a1", "2.0b0", "2.0.post0", "2.0.dev3"):
            self.assertIsNotNone(key("heron", text), text)

    def test_order(self):
        ascending(self, "heron", ["3.1.dev0", "3.1.dev1", "3.1a1", "3.1a2", "3.1b1",
                                  "3.1rc1", "3.1", "3.1.post0", "3.1.post3", "3.1.0.1",
                                  "3.2.dev0", "3.10", "1!0.3"])
        ascending(self, "heron", ["2.0rc1", "2.0", "2.0.post3"])
        ascending(self, "heron", ["1", "1.0.0.0.1", "1.1"])

    def test_same(self):
        same(self, "heron", "2.0", "2", "2.0.0", "0!2.0", "2.0.0.0.0")
        same(self, "heron", "2.0rc1", "2.0.0rc1", "0!2rc1")


class CraneTest(unittest.TestCase):
    def test_spec_examples(self):
        for text in ("1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1"):
            self.assertIsNotNone(key("crane", text), text)

    def test_syntax(self):
        invalid(self, "crane", "a1.0", "1.0-", "01:1.0", "1.0-1-2", "1.0 ", "1.1234567890",
                "1.0-1234567890", ":1.0", "1:", "1.0_1", "1.0-a_b", "1:a", "")
        for text in ("1", "0:1.0", "1.000000001", "1.0~", "1.0-a", "1.0-~", "1.0+", "007"):
            self.assertIsNotNone(key("crane", text), text)

    def test_order(self):
        ascending(self, "crane", ["1.0~~", "1.0~", "1.0~rc1", "1.0", "1.0-1", "1.0-a",
                                  "1.0a", "1.0.1", "1.0+1", "1.1", "1.10+dfsg.1", "1:0.1",
                                  "2:0.9~rc1-1"])
        ascending(self, "crane", ["1.0-0~", "1.0", "1.0-0.1", "1.0-1~a", "1.0-1"])
        ascending(self, "crane", ["1.0A", "1.0a", "1.0b"])
        ascending(self, "crane", ["1.2", "1.2-3"])

    def test_same(self):
        same(self, "crane", "1.2", "1.2-0", "0:1.2", "0:1.2-0", "1.02", "001.2-00")


if __name__ == "__main__":
    unittest.main()
