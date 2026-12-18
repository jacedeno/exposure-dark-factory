"""Unit tests of top-level packages and `via` (spec stage 3, "Top-level packages"; D-54..D-56)."""
from __future__ import annotations

import unittest

from app import graph

from .base import Harness


def needs(*pairs):
    return [{"package": p, "range": {"introduced": None, "fixed": None}} for p in pairs]


class GraphTest(unittest.TestCase):
    def via(self, edges):
        nodes = {("plain", p) for p in edges} | {("plain", q) for t in edges.values() for q in t}
        return {p[1]: list(v) for p, v in graph.via(graph.edges(
            nodes, lambda p: [("plain", q) for q in edges.get(p[1], ())])).items()}

    def test_chain(self):
        self.assertEqual(self.via({"a": ["b"], "b": ["c"]}),
                         {"a": ["a"], "b": ["a"], "c": ["a"]})

    def test_diamond_and_two_tops(self):
        self.assertEqual(self.via({"a": ["b", "c"], "b": ["d"], "c": ["d"], "e": ["d"]}),
                         {"a": ["a"], "b": ["a"], "c": ["a"], "d": ["a", "e"], "e": ["e"]})

    def test_cycle(self):
        self.assertEqual(self.via({"a": ["b"], "b": ["a"], "c": ["a"]}),
                         {"a": ["c"], "b": ["c"], "c": ["c"]})
        self.assertEqual(self.via({"a": ["b"], "b": ["a"], "c": []}),
                         {"a": [], "b": [], "c": ["c"]})

    def test_unrun_packages_and_other_ecosystems_give_no_edge(self):
        found = graph.via(graph.edges(
            [("plain", "a"), ("wren", "b"), ("plain", "c")],
            lambda p: {("plain", "a"): [("plain", "b"), ("plain", "x")],
                       ("plain", "c"): [("plain", "a")]}.get(p, [])))
        self.assertEqual(found, {("plain", "a"): ("c",), ("wren", "b"): ("b",),
                                 ("plain", "c"): ("c",)})


class ViaTest(Harness):
    def rows(self):
        return {(r["deployment_id"], r["package"]): r["via"]
                for r in self.exposures()[1]["exposures"] if r["ecosystem"] == "wren"}

    def release(self, package, version, day=0, ecosystem="wren", requires=()):  # pylint: disable=arguments-differ,too-many-arguments,too-many-positional-arguments
        return self.call("POST", "/releases", "feed", {
            "ecosystem": ecosystem, "package": package, "version": version, "day": day,
            "requires": needs(*requires)})

    def test_via_follows_the_scan(self):
        self.release("libz", "1.0.0")
        self.release("api", "1.0.0", requires=["libz"])
        self.release("worker", "1.0.0", requires=["libz", "gone"])
        self.release("api", "2.0.0")
        self.release("libz", "1.0.0", ecosystem="heron")
        self.advisory("A1", "libz", [{"introduced": None, "fixed": "2.0.0"}], ecosystem="wren")
        self.advisory("A2", "api", [{"introduced": None, "fixed": "9.0.0"}], ecosystem="wren")
        self.advisory("A3", "libz", [{"introduced": None, "fixed": "2.0"}], ecosystem="heron")
        status, body = self.scan("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
                                        ("wren", "worker", "1.0.0"), ("heron", "libz", "1.0")])
        self.assertEqual(status, 200)
        self.assertEqual(self.rows(), {("d1", "libz"): ["api", "worker"], ("d1", "api"): ["api"]})
        rows = self.exposures()[1]["exposures"]
        self.assertEqual(list(rows[0]), ["deployment_id", "advisory_id", "ecosystem", "package",
                                         "version", "via", "opened_day", "fix_by", "exploited",
                                         "overdue", "accepted_until"])
        heron = [r for r in rows if r["ecosystem"] == "heron"]
        self.assertEqual(heron[0]["via"], ["libz"])
        # a new api no longer requires libz: the graph changes, the exposure stays the same
        opened = {r["advisory_id"]: r["opened_day"] for r in rows}
        self.scan("d1", [("wren", "libz", "1.0.0"), ("wren", "api", "2.0.0"),
                         ("wren", "worker", "1.0.0")], day=3)
        self.assertEqual(self.rows(), {("d1", "libz"): ["worker"], ("d1", "api"): ["api"]})
        self.assertEqual({r["advisory_id"]: r["opened_day"]
                          for r in self.exposures()[1]["exposures"]},
                         {"A1": opened["A1"], "A2": opened["A2"]})


if __name__ == "__main__":
    unittest.main()
