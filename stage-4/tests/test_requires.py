"""Unit tests of requirements on releases (spec stage 3, "Requirements"; D-50..D-53)."""
from __future__ import annotations

import unittest

from .base import Harness

LIBZ = {"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}


def release(requires, package="app", version="2.1.0", ecosystem="wren", day=0):
    body = {"ecosystem": ecosystem, "package": package, "version": version, "day": day}
    if requires is not ...:
        body["requires"] = requires
    return body


class RequiresTest(Harness):
    def post(self, body, key=None):
        return self.call("POST", "/releases", "feed", body, key=key)

    def test_record_always_shows_requires(self):
        status, body = self.post(release([LIBZ]))
        self.assertEqual((status, body), (201, {"release": {
            "ecosystem": "wren", "package": "app", "version": "2.1.0", "day": 0,
            "requires": [LIBZ]}}))
        self.assertEqual(list(body["release"]), ["ecosystem", "package", "version", "day",
                                                 "requires"])
        self.assertEqual(self.post(release(..., version="2.2.0"))[1]["release"]["requires"], [])
        self.assertEqual(self.post(release([], version="2.3.0"))[1]["release"]["requires"], [])

    def test_record_keeps_order_and_text(self):
        requires = [{"package": "zz", "range": {"introduced": None, "fixed": "1.0.0+b1"}},
                    {"package": "aa", "range": {"fixed": "2.0.0-rc.1", "introduced": None}},
                    {"range": {"introduced": "1.0.0", "fixed": None}, "package": "mm"}]
        status, body = self.post(release(requires))
        self.assertEqual(status, 201)
        self.assertEqual(body["release"]["requires"], [
            {"package": "zz", "range": {"introduced": None, "fixed": "1.0.0+b1"}},
            {"package": "aa", "range": {"introduced": None, "fixed": "2.0.0-rc.1"}},
            {"package": "mm", "range": {"introduced": "1.0.0", "fixed": None}}])
        self.assertEqual([list(one) for one in body["release"]["requires"]],
                         [["package", "range"]] * 3)
        self.assertEqual([list(one["range"]) for one in body["release"]["requires"]],
                         [["introduced", "fixed"]] * 3)

    def test_ranges_follow_the_ecosystem(self):
        heron = {"package": "libz", "range": {"introduced": "1.0rc1", "fixed": "2"}}
        self.assertEqual(self.post(release([heron], ecosystem="heron", version="1.0"))[0], 201)
        self.assertEqual(self.post(release([heron]))[0], 422)        # not wren versions
        plain = {"package": "libz", "range": {"introduced": "1.0.0", "fixed": None}}
        self.assertEqual(self.post(release([plain], ecosystem="plain", version="1.0.0"))[0],
                         201)
        both_null = {"package": "libz", "range": {"introduced": None, "fixed": None}}
        self.assertEqual(self.post(release([both_null], version="3.0.0"))[0], 201)

    def test_invalid_requires(self):
        ten = [{"package": f"p{i}", "range": {"introduced": None, "fixed": "1.0.0"}}
               for i in range(10)]
        self.assertEqual(self.post(release(ten, version="1.0.0"))[0], 201)
        bad = [
            None, {}, "libz", 1, ten + [LIBZ],
            [{"package": "app", "range": LIBZ["range"]}],                  # itself
            [LIBZ, {"package": "libz", "range": {"introduced": None, "fixed": None}}],  # twice
            [{"package": "libz"}], [{"range": LIBZ["range"]}],
            [{**LIBZ, "ecosystem": "wren"}], [{**LIBZ, "extra": 1}],
            [{"package": "Libz", "range": LIBZ["range"]}],
            [{"package": None, "range": LIBZ["range"]}],
            [{"package": "libz", "range": None}],
            [{"package": "libz", "range": [None, "1.0.0"]}],
            [{"package": "libz", "range": {"introduced": "1.0.0"}}],
            [{"package": "libz", "range": {"introduced": None, "fixed": None, "x": None}}],
            [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "2.0.0"}}],
            [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
            [{"package": "libz", "range": {"introduced": "1.0", "fixed": None}}],
            [{"package": "libz", "range": {"introduced": 1, "fixed": None}}],
            [{"package": "libz", "range": {"introduced": "1." + "1" * 63, "fixed": None}}],
            [None], ["libz"],
        ]
        for value in bad:
            self.assertEqual(self.code("POST", "/releases", "feed", release(value)),
                             (422, "validation_failed"), value)
        self.assertEqual(self.post(release([LIBZ]))[0], 201)

    def test_duplicate_release_whatever_its_requires(self):
        self.assertEqual(self.post(release([LIBZ]))[0], 201)
        self.assertEqual(self.code("POST", "/releases", "feed", release([], version="2.1.0+b")),
                         (409, "already_released"))

    def test_idempotency_compares_requires(self):
        body = release([LIBZ])
        first = self.post(body, key="r1")
        self.assertEqual(self.post(body, key="r1"), first)
        self.assertEqual(self.code("POST", "/releases", "feed", release([]), key="r1"),
                         (409, "idempotency_key_reuse"))

    def test_requires_survive_a_restart(self):
        self.post(release([LIBZ]))
        self.service.log.close()
        from app.service import Service  # pylint: disable=import-outside-toplevel
        self.service = Service(self.folder.name)
        found = self.service.state.release(("wren", "app"), (( 2, 1, 0), 1, ()))
        self.assertEqual([(r.package, r.range) for r in found.requires],
                         [(("wren", "libz"), (((1, 2, 0), 1, ()), ((2, 0, 0), 1, ())))])


if __name__ == "__main__":
    unittest.main()
